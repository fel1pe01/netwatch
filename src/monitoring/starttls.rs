//! STARTTLS: what a client says before the TLS handshake on the ports that begin in clear text.

use crate::monitoring::connect::{quoted, Failure};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout_at;

/// How much a server may say before the handshake.
const MAX_REPLY: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartTls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
}

impl StartTls {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Smtp => 587,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
        }
    }

    /// What the client sends and how the last line of the answer must begin. The server speaks
    /// first.
    fn dialogue(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Smtp => &[
                ("", "220"),
                ("EHLO netwatch\r\n", "250"),
                ("STARTTLS\r\n", "220"),
            ],
            Self::Imap => &[("", "* OK"), ("a1 STARTTLS\r\n", "a1 OK")],
            Self::Pop3 => &[("", "+OK"), ("STLS\r\n", "+OK")],
            Self::Ftp => &[("", "220"), ("AUTH TLS\r\n", "234")],
        }
    }

    /// Whether a line ends the answer to `sent`.
    fn is_last(self, line: &str, sent: &str) -> bool {
        match self {
            // "250-SIZE" goes on, "250 HELP" does not
            Self::Smtp | Self::Ftp => {
                let code = line.as_bytes();
                code.len() >= 3
                    && code[..3].iter().all(u8::is_ascii_digit)
                    && code.get(3) != Some(&b'-')
            }
            Self::Imap => sent.is_empty() || line.starts_with("a1 "),
            Self::Pop3 => true,
        }
    }

    /// Leaves the connection where the TLS handshake begins.
    pub(crate) async fn negotiate(
        self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        deadline: tokio::time::Instant,
    ) -> Result<(), Failure> {
        let failed = |e: std::io::Error| Failure::Phase("starttls", e.to_string());
        for (send, expected) in self.dialogue() {
            let reply = timeout_at(deadline, async {
                stream.write_all(send.as_bytes()).await?;
                self.last_line(stream, send).await
            })
            .await
            .map_err(|_| Failure::Timeout("starttls"))?
            .map_err(failed)?;
            if !reply.starts_with(expected) {
                return Err(Failure::Phase(
                    "starttls",
                    format!(
                        "the server answered {} to {:?}",
                        quoted(&reply),
                        if send.is_empty() {
                            "the connection"
                        } else {
                            send.trim_end()
                        }
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Byte by byte, to leave in the socket whatever comes after the answer: it belongs to TLS.
    async fn last_line(
        self,
        stream: &mut (impl AsyncRead + Unpin),
        sent: &str,
    ) -> std::io::Result<String> {
        let mut line = Vec::new();
        for _ in 0..MAX_REPLY {
            match stream.read_u8().await? {
                b'\n' => {
                    let text = String::from_utf8_lossy(&line).trim_end().to_string();
                    if self.is_last(&text, sent) {
                        return Ok(text);
                    }
                    line.clear();
                }
                byte => line.push(byte),
            }
        }
        Err(std::io::Error::other(
            "the answer of the server is too long",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the dialogue against what a server says; returns the outcome and what it heard.
    async fn talk(protocol: StartTls, server: &str) -> (Result<(), String>, String) {
        let (mut client, mut peer) = tokio::io::duplex(16 * 1024);
        peer.write_all(server.as_bytes()).await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
        let outcome = protocol.negotiate(&mut client, deadline).await;
        let outcome = outcome.map_err(|e| e.describe(200, "").0);
        let mut rest = String::new();
        if outcome.is_ok() {
            peer.shutdown().await.unwrap();
            client.read_to_string(&mut rest).await.unwrap();
        }
        drop(client);
        let mut heard = String::new();
        peer.read_to_string(&mut heard).await.unwrap();
        (outcome, format!("{heard}|{rest}"))
    }

    // Nothing here goes through the network: the clock only moves when somebody waits for it
    #[tokio::test(start_paused = true)]
    async fn every_protocol_gets_to_the_handshake() {
        let smtp = "220-mx.example\r\n220 ready\r\n250-mx.example\r\n250-SIZE 1\r\n250 STARTTLS\r\n220 go\r\nTLS";
        assert_eq!(
            talk(StartTls::Smtp, smtp).await,
            (Ok(()), "EHLO netwatch\r\nSTARTTLS\r\n|TLS".to_string())
        );
        let imap = "* OK ready\r\n* CAPABILITY IMAP4rev1\r\na1 OK begin\r\n";
        assert_eq!(
            talk(StartTls::Imap, imap).await,
            (Ok(()), "a1 STARTTLS\r\n|".to_string())
        );
        let pop3 = "+OK ready\r\n+OK begin\r\n";
        assert_eq!(
            talk(StartTls::Pop3, pop3).await,
            (Ok(()), "STLS\r\n|".to_string())
        );
        let ftp = "220 ready\r\n234 begin\r\n";
        assert_eq!(
            talk(StartTls::Ftp, ftp).await,
            (Ok(()), "AUTH TLS\r\n|".to_string())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_says_what_the_server_answered() {
        let refused = "220 ready\r\n250 mx.example\r\n502 5.5.1 not here\r\n";
        assert_eq!(
            talk(StartTls::Smtp, refused).await.0.unwrap_err(),
            "starttls: the server answered \"502 5.5.1 not here\" to \"STARTTLS\""
        );
        assert_eq!(
            talk(StartTls::Imap, "* BYE full\r\n").await.0.unwrap_err(),
            "starttls: the server answered \"* BYE full\" to \"the connection\""
        );
        assert_eq!(
            talk(StartTls::Pop3, "+OK no end of line")
                .await
                .0
                .unwrap_err(),
            "timeout after 200 ms (starttls)"
        );
        let endless = "250-more\r\n".repeat(1000);
        assert!(talk(StartTls::Smtp, &endless)
            .await
            .0
            .unwrap_err()
            .contains("too long"));
    }
}
