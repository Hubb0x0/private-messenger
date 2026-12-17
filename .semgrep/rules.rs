// Fichier de test des règles semgrep du projet (`semgrep --test .semgrep/`).
// Chaque ligne annotée `ruleid:` doit être détectée, chaque ligne `ok:` ne doit pas l'être.

fn logs(secret: &str) {
    // ruleid: no-stdout-stderr-print
    println!("{}", secret);
    // ruleid: no-stdout-stderr-print
    eprintln!("{}", secret);
    // ruleid: no-stdout-stderr-print
    dbg!(secret);
    // ok: no-stdout-stderr-print
    let _ = format!("{}", secret.len());
}

fn parse(input: Option<u8>) -> u8 {
    // ruleid: no-unwrap-expect-in-production
    let a = input.unwrap();
    // ruleid: no-unwrap-expect-in-production
    let b = input.expect("valeur");
    // ok: no-unwrap-expect-in-production
    let c = input.unwrap_or(0);
    a + b + c
}

#[cfg(test)]
mod tests {
    #[test]
    fn autorise_dans_les_tests() {
        // ok: no-unwrap-expect-in-production
        let _ = Some(1).unwrap();
    }
}

fn reseau() {
    // ruleid: no-direct-network-outside-transport
    let _ = std::net::TcpStream::connect("127.0.0.1:1");
    // ruleid: no-direct-network-outside-transport
    let _ = UdpSocket::bind("0.0.0.0:0");
}
