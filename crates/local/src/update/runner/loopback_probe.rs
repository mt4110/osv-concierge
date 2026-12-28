use std::{
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    time::Duration,
};

fn main() -> io::Result<()> {
    let mut interfaces = fs::read_dir("/sys/class/net")?;
    assert_eq!(
        interfaces.next().transpose()?.map(|e| e.file_name()),
        Some("lo".into())
    );
    assert!(interfaces.next().is_none());

    let deadline = Duration::from_secs(1);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect_timeout(&listener.local_addr()?, deadline)?;
    let (mut server, peer) = listener.accept()?;
    assert!(peer.ip().is_loopback());
    server.set_read_timeout(Some(deadline))?;
    client.write_all(b"ping")?;
    let mut message = [0; 4];
    server.read_exact(&mut message)?;
    assert_eq!(&message, b"ping");

    // IANA documentation address. No packet should leave this namespace.
    let remote = SocketAddr::from(([192, 0, 2, 1], 443));
    let tcp = TcpStream::connect_timeout(&remote, deadline).unwrap_err();
    let udp = UdpSocket::bind("0.0.0.0:0")?
        .send_to(b"probe", remote)
        .unwrap_err();
    assert_eq!(tcp.kind(), io::ErrorKind::NetworkUnreachable);
    assert_eq!(udp.kind(), io::ErrorKind::NetworkUnreachable);
    println!("concierge: loopback only, TCP verified, external TCP and UDP unreachable");
    Ok(())
}
