use super::*;

/// The offer as the Windows client sent it in the lab (quoted-printable, own capture; the file
/// ID replaced).
const OBSERVED_PUBLISH: &[u8] = b"<request xmlns=3D\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" =\r\nrequestId=3D\"1\">\r\n<publishFile>\r\n<fileInfo embedded=3D\"false\">\r\n<id>{00000000-1111-4222-8333-444444444444}</id>\r\n<name>ft-test.bin</name>\r\n<size>100000</size>\r\n</fileInfo>\r\n</publishFile>\r\n</request>\r\n";

#[test]
fn reads_the_observed_offer() {
    let xml = decode_quoted_printable(OBSERVED_PUBLISH).unwrap();
    let m = parse(std::str::from_utf8(&xml).unwrap()).unwrap();
    assert_eq!(
        m,
        Message::Publish {
            request: 1,
            file: FileInfo {
                id: "{00000000-1111-4222-8333-444444444444}".into(),
                name: "ft-test.bin".into(),
                size: 100_000,
            }
        }
    );
}

#[test]
fn reads_the_observed_info_messages() {
    let ok = r#"<response xmlns="http://schemas.microsoft.com/rtc/2009/05/filetransfer" requestId="1" code="success"/>"#;
    assert_eq!(
        parse(ok).unwrap(),
        Message::Response {
            request: 1,
            code: Code::Success,
            reason: None
        }
    );
    let dl = "<request xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" requestId=\"2\">\r\n<downloadFile>\r\n<fileInfo embedded=\"false\">\r\n<id>{A}</id>\r\n<name>ft-test.bin</name>\r\n</fileInfo>\r\n</downloadFile>\r\n</request>";
    assert_eq!(
        parse(dl).unwrap(),
        Message::Download {
            request: 2,
            id: "{A}".into(),
            name: "ft-test.bin".into()
        }
    );
    let progress = "<notify xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" notifyId=\"4\">\r\n<fileTransferProgress>\r\n<transferId>2</transferId>\r\n<bytesReceived>\r\n<from>0</from>\r\n<to>99999</to>\r\n</bytesReceived>\r\n</fileTransferProgress>\r\n</notify>";
    assert_eq!(
        parse(progress).unwrap(),
        Message::Progress {
            notify: 4,
            transfer: 2,
            from: 0,
            to: 99_999
        }
    );
}

#[test]
fn what_we_write_reads_back() {
    let file = FileInfo {
        id: file_id([7; 16]),
        name: "Bericht <März> & \"Plan\".pdf".into(),
        size: 12_345,
    };
    assert_eq!(
        parse(&publish(1, &file)).unwrap(),
        Message::Publish {
            request: 1,
            file: file.clone()
        }
    );
    assert_eq!(
        parse(&download(2, &file.id, &file.name)).unwrap(),
        Message::Download {
            request: 2,
            id: file.id.clone(),
            name: file.name.clone()
        }
    );
    assert_eq!(
        parse(&cancel(3, 2, &file)).unwrap(),
        Message::Cancel {
            request: 3,
            transfer: 2,
            id: file.id.clone()
        }
    );
    assert_eq!(
        parse(&response(2, Code::Failure, Some("requestCancelled"))).unwrap(),
        Message::Response {
            request: 2,
            code: Code::Failure,
            reason: Some("requestCancelled".into())
        }
    );
    assert_eq!(
        parse(&progress(4, 2, 0, 12_344)).unwrap(),
        Message::Progress {
            notify: 4,
            transfer: 2,
            from: 0,
            to: 12_344
        }
    );
    // Through quoted-printable as in the INVITE.
    let qp = encode_quoted_printable(&publish(1, &file));
    assert!(qp.lines().all(|l| l.len() <= 76));
    let back = decode_quoted_printable(qp.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(back).unwrap(), publish(1, &file));
}

#[test]
fn file_ids_look_like_the_observed_ones() {
    let id = file_id([0xab; 16]);
    assert_eq!(id.len(), 38);
    assert!(id.starts_with('{') && id.ends_with('}'));
    assert_eq!(&id[15..16], "4");
}

#[test]
fn hostile_messages_are_refused() {
    for bad in [
        "<request requestId=\"1\"><publishFile/></request>",
        "<x xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\"/>",
        "<response xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" requestId=\"1\" code=\"maybe\"/>",
        "<!DOCTYPE a [<!ENTITY e \"x\">]><request xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" requestId=\"1\"/>",
        "<request xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" requestId=\"1\"><publishFile><fileInfo><id>a</id><name>a&#10;b</name><size>1</size></fileInfo></publishFile></request>",
        "<request xmlns=\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" requestId=\"1\"><publishFile><fileInfo><id>a</id><name>a</name><size>-1</size></fileInfo></publishFile></request>",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(parse(&"a".repeat(MAX_MESSAGE + 1)).is_err());
    assert_eq!(decode_quoted_printable(b"=ZZ"), Err(Error::Encoding));
}

#[test]
fn frames_round_trip_across_packet_boundaries() {
    let file: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut stream = frame::start(2);
    for f in frame::data(&file) {
        assert!(f.len() <= frame::MAX_PAYLOAD + 3);
        stream.extend(f);
    }
    stream.extend(frame::end(2));
    let mut r = frame::Reader::new();
    let mut got = Vec::new();
    let mut events = Vec::new();
    for piece in stream.chunks(333) {
        for e in r.push(piece).unwrap() {
            match e {
                frame::Event::Data(d) => got.extend(d),
                other => events.push(other),
            }
        }
    }
    assert_eq!(got, file);
    assert_eq!(events, vec![frame::Event::Start(2), frame::Event::End(2)]);
}

#[test]
fn a_broken_stream_stops_reading() {
    let mut r = frame::Reader::new();
    assert!(r.push(&[9, 0, 0]).is_err());
    assert!(r.push(&frame::start(1)).is_err());
    let mut r = frame::Reader::new();
    assert!(r
        .push(&frame::frame(frame::START, b"not a number"))
        .is_err());
}

#[test]
fn both_sides_run_the_observed_flow() {
    use transfer::*;
    let file = FileInfo {
        id: file_id([1; 16]),
        name: "a.bin".into(),
        size: 3000,
    };
    let mut s = Sender::new(file.clone());
    let mut r = Receiver::new(file.clone(), 7);
    let accept = r.accept();
    assert!(matches!(
        accept[0],
        Message::Response {
            request: 7,
            code: Code::Success,
            ..
        }
    ));
    assert_eq!(accept.len(), 2);
    let mut answers = Vec::new();
    for m in &accept {
        answers.extend(s.on_message(m));
    }
    assert_eq!(
        answers,
        vec![Message::Response {
            request: 2,
            code: Code::Pending,
            reason: None
        }]
    );
    assert_eq!(s.transfer(), Some(2));
    let content: Vec<u8> = (0..3000u32).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let mut stream = frame::start(2);
    for f in frame::data(&content) {
        stream.extend(f);
    }
    stream.extend(frame::end(2));
    let mut reader = frame::Reader::new();
    let mut got = Vec::new();
    let mut progress = Vec::new();
    for e in reader.push(&stream).unwrap() {
        let (d, m) = r.on_frame(e);
        got.extend(d);
        progress.extend(m);
    }
    assert_eq!(got, content);
    assert_eq!(r.outcome(), &Outcome::Done);
    s.all_sent();
    let fin: Vec<Message> = progress.iter().flat_map(|m| s.on_message(m)).collect();
    assert_eq!(
        fin,
        vec![Message::Response {
            request: 2,
            code: Code::Success,
            reason: None
        }]
    );
    assert_eq!(s.outcome(), &Outcome::Done);
}

#[test]
fn declines_and_oversized_data_end_the_transfer() {
    use transfer::*;
    let file = FileInfo {
        id: "{X}".into(),
        name: "a".into(),
        size: 10,
    };
    let mut s = Sender::new(file.clone());
    let mut r = Receiver::new(file.clone(), 1);
    // Declined before the download: nothing is sent (the call ends with BYE).
    assert!(r.decline().is_empty());
    assert_eq!(r.outcome(), &Outcome::Cancelled);
    s.on_message(&Message::Response {
        request: 1,
        code: Code::Failure,
        reason: Some(CANCELLED.into()),
    });
    assert_eq!(s.outcome(), &Outcome::Cancelled);
    // Data before acceptance ends the transfer (issue #484); more than offered fails.
    let mut early = Receiver::new(file.clone(), 1);
    assert!(early.on_frame(frame::Event::Start(2)).0.is_empty());
    assert!(matches!(early.outcome(), Outcome::Failed(_)));
    assert!(early.accept().is_empty(), "no acceptance after the failure");
    let mut r = Receiver::new(file, 1);
    r.accept();
    r.on_frame(frame::Event::Start(2));
    r.on_frame(frame::Event::Data(vec![0; 8]));
    r.on_frame(frame::Event::Data(vec![0; 8]));
    assert!(matches!(r.outcome(), Outcome::Failed(_)));
    // A download for another file is refused.
    let mut s = Sender::new(FileInfo {
        id: "{A}".into(),
        name: "a".into(),
        size: 1,
    });
    let a = s.on_message(&Message::Download {
        request: 2,
        id: "{B}".into(),
        name: "a".into(),
    });
    assert!(matches!(
        a[0],
        Message::Response {
            code: Code::Failure,
            ..
        }
    ));
    assert_eq!(s.transfer(), None);
}

#[test]
fn an_early_completion_report_fails_the_sender() {
    use transfer::*;
    let file = FileInfo {
        id: "{X}".into(),
        name: "a".into(),
        size: 10,
    };
    let mut s = Sender::new(file.clone());
    s.on_message(&Message::Download {
        request: 2,
        id: "{X}".into(),
        name: "a".into(),
    });
    // The receiver claims the whole file before we sent it: no success, the transfer fails.
    let out = s.on_message(&Message::Progress {
        notify: 4,
        transfer: 2,
        from: 0,
        to: 9,
    });
    assert!(out.is_empty());
    assert!(matches!(s.outcome(), Outcome::Failed(_)));
}
