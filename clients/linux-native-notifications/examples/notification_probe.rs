//! Native protocol probe. Only fixed words are emitted; no bus data is logged.
use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};
use wobbegong_linux_native_notifications::{Failure, receive_action};

fn report(label: &str) {
    println!("{label}");
    io::stdout().flush().unwrap();
}

fn main() {
    let cancel = std::env::args().nth(1).as_deref() == Some("cancel");
    let stop = AtomicBool::new(false);
    futures_lite::future::block_on(async {
        let receipt = receive_action(&stop, || {
            report("POSTED");
            if cancel {
                stop.store(true, Ordering::Release);
            }
        })
        .await;
        let mut receipt = match receipt {
            Ok(Some(receipt)) => receipt,
            Ok(None) => {
                report("NONE");
                return;
            }
            Err(Failure::Unavailable) => {
                report("UNAVAILABLE");
                return;
            }
            Err(Failure::Retired) => {
                report("RETIRED");
                return;
            }
            Err(Failure::CleanupUnconfirmed) => {
                report("CLEANUP_UNCONFIRMED");
                return;
            }
        };
        report("RECEIPT");
        loop {
            let mut line = String::new();
            assert!(io::stdin().read_line(&mut line).unwrap() > 0);
            match line.trim() {
                "STOP" => {
                    stop.store(true, Ordering::Release);
                }
                "CHECK" => {
                    report(if receipt.check_current(&stop).await.is_ok() {
                        "CURRENT"
                    } else {
                        "RETIRED"
                    });
                }
                "CLOSE" => break,
                _ => panic!("Invalid probe command"),
            }
        }
        report(if receipt.close().await.is_ok() {
            "CLOSED"
        } else {
            "CLEANUP_UNCONFIRMED"
        });
    });
}
