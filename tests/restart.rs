//! The gateway as a process: who may use a database, and how it starts and
//! stops.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aria_push_gateway::auth_test_helpers::create_token;

const SECRET: &str = "0123456789abcdef0123456789abcdef-test";

/// A directory with a database and a config per HTTP port; removed, with any
/// process still running, when the test ends.
struct Site {
    dir: PathBuf,
    processes: Vec<Child>,
}

impl Site {
    fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("gw-process-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self {
            dir,
            processes: Vec::new(),
        }
    }

    /// Start a gateway; returns its index and HTTP address.
    fn start(&mut self) -> (usize, SocketAddr) {
        let http = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        (self.start_on(http), http)
    }

    /// Start a gateway listening on `http`; returns its index.
    fn start_on(&mut self, http: SocketAddr) -> usize {
        let config = self.dir.join(format!("{}.toml", http.port()));
        std::fs::write(
            &config,
            format!(
                "[server]\nlisten = \"{http}\"\npublic_url = \"http://{http}\"\n\
                 [database]\nurl = \"sqlite:{}?mode=rwc\"\n\
                 [auth]\nsecret = \"{SECRET}\"\n[push]\n",
                self.dir.join("gateway.db").display()
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_aria-gateway"))
            .arg("--config")
            .arg(&config)
            .current_dir(&self.dir)
            .env_clear()
            .env("SIP_ALLOW_LOCAL_TARGETS", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        self.processes.push(child);
        self.processes.len() - 1
    }

    /// The exit code of process `index` and its output, if it ends in `within`.
    fn exit(&mut self, index: usize, within: Duration) -> Option<(Option<i32>, String)> {
        let child = &mut self.processes[index];
        let deadline = Instant::now() + within;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut output = String::new();
        for pipe in [
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read>),
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read>),
        ]
        .into_iter()
        .flatten()
        {
            let mut pipe = pipe;
            pipe.read_to_string(&mut output).unwrap();
        }
        Some((child.try_wait().unwrap().and_then(|s| s.code()), output))
    }

    fn terminate(&mut self, index: usize) -> Option<(Option<i32>, String)> {
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(self.processes[index].id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        self.exit(index, Duration::from_secs(3))
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn healthy(http: SocketAddr, within: Duration) {
    let deadline = Instant::now() + within;
    while reqwest::get(format!("http://{http}/health")).await.is_err() {
        assert!(Instant::now() < deadline, "not listening in {within:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn register_device(http: SocketAddr, transport: &str, pbx_port: u16) {
    let token = create_token("user-1", SECRET, 3600).unwrap();
    let response = reqwest::Client::new()
        .post(format!("http://{http}/v1/devices"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "platform": "android",
            "push_token": "push",
            "sip_username": "1001",
            "sip_password": "secret",
            "sip_domain": "127.0.0.1",
            "sip_port": pbx_port,
            "sip_transport": transport,
            "sip_display_name": "Test",
        }))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success(), "{}", response.status());
}

#[tokio::test]
async fn a_second_gateway_on_the_same_database_does_nothing() {
    let pbx = UdpSocket::bind("127.0.0.1:0").unwrap();
    pbx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut site = Site::new();
    let (first, http) = site.start();
    healthy(http, Duration::from_secs(10)).await;
    register_device(http, "udp", pbx.local_addr().unwrap().port()).await;
    let mut buf = [0u8; 4096];
    let (_, registered_from) = pbx.recv_from(&mut buf).unwrap();

    let (second, _) = site.start();
    let (code, output) = site
        .exit(second, Duration::from_secs(5))
        .expect("the second gateway kept running");
    assert_ne!(code, Some(0));
    assert!(output.contains("another gateway"), "{output}");
    pbx.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    while let Ok((_, from)) = pbx.recv_from(&mut buf) {
        assert_eq!(from, registered_from, "the second gateway sent SIP");
    }
    assert!(
        site.exit(first, Duration::ZERO).is_none(),
        "the first stopped"
    );
}

#[tokio::test]
async fn startup_and_sigterm_do_not_wait_for_a_silent_pbx() {
    // Takes TCP connections into its backlog and never answers TLS.
    let pbx = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut site = Site::new();
    let (first, http) = site.start();
    healthy(http, Duration::from_secs(10)).await;
    register_device(http, "tls", pbx.local_addr().unwrap().port()).await;
    site.terminate(first).expect("did not stop");

    let (second, http) = site.start();
    healthy(http, Duration::from_secs(2)).await;
    let (code, output) = site.terminate(second).expect("did not stop");
    assert_eq!(code, Some(0), "{output}");
}

#[tokio::test]
async fn a_killed_gateway_leaves_the_database_free() {
    let mut site = Site::new();
    let (first, http) = site.start();
    healthy(http, Duration::from_secs(10)).await;
    site.processes[first].kill().unwrap();
    site.processes[first].wait().unwrap();
    let (_, http) = site.start();
    healthy(http, Duration::from_secs(10)).await;
}

#[tokio::test]
async fn a_gateway_whose_port_is_taken_fails_before_it_restores() {
    let pbx = UdpSocket::bind("127.0.0.1:0").unwrap();
    pbx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut site = Site::new();
    let (first, http) = site.start();
    healthy(http, Duration::from_secs(10)).await;
    register_device(http, "udp", pbx.local_addr().unwrap().port()).await;
    let mut buf = [0u8; 4096];
    pbx.recv_from(&mut buf).unwrap();
    site.terminate(first).expect("did not stop");
    pbx.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    while pbx.recv_from(&mut buf).is_ok() {}

    let _taken = TcpListener::bind(http).unwrap();
    let second = site.start_on(http);
    let (code, _) = site
        .exit(second, Duration::from_secs(5))
        .expect("kept running");
    assert_ne!(code, Some(0));
    assert!(pbx.recv_from(&mut buf).is_err(), "it sent SIP first");
}
