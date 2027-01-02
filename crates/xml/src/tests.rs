use super::*;

fn p(s: &str) -> Result<Element, Error> {
    parse(s, &Limits::default())
}

#[test]
fn parses_a_protocol_document() {
    let doc = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- comment -->
<provisioningGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisioninggrouplist" subnet="172.24.32.0">
  <provisioningGroup name="ServerConfiguration" />
  <x:extra xmlns:x="urn:x" a='1'>a &lt;b&gt; &amp; &#65;&#x42; <![CDATA[<raw>&amp;]]></x:extra>
</provisioningGroupList>"#;
    let root = p(doc).unwrap();
    assert_eq!(root.name, "provisioningGroupList");
    assert_eq!(
        root.namespace.as_deref(),
        Some("http://schemas.microsoft.com/2006/09/sip/provisioninggrouplist")
    );
    assert_eq!(root.attr("subnet"), Some("172.24.32.0"));
    let g = root.child("provisioningGroup").unwrap();
    assert_eq!(g.attr("name"), Some("ServerConfiguration"));
    assert_eq!(
        g.namespace, root.namespace,
        "default namespace is inherited"
    );
    let x = root.child("extra").unwrap();
    assert_eq!(x.namespace.as_deref(), Some("urn:x"));
    assert_eq!(x.attr("a"), Some("1"));
    assert_eq!(x.text(), "a <b> & AB <raw>&amp;");
}

#[test]
fn dtd_and_entities_are_refused() {
    let laughs = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>
<lolz>&lol2;</lolz>"#;
    assert_eq!(p(laughs), Err(Error::DtdNotAllowed));
    let xxe = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#;
    assert_eq!(p(xxe), Err(Error::DtdNotAllowed));
    assert_eq!(p("<a>&xxe;</a>"), Err(Error::UnknownEntity));
    assert_eq!(p("<a>&#0;</a>"), Err(Error::BadCharReference));
    assert_eq!(p("<a>&#xD800;</a>"), Err(Error::BadCharReference));
    assert_eq!(p("<a b='&#1;'/>"), Err(Error::BadCharReference));
}

#[test]
fn well_formedness_is_enforced() {
    assert_eq!(p("<a><b></a></b>"), Err(Error::MismatchedTag));
    assert!(
        matches!(p("<a></ a>"), Err(Error::Syntax(_))),
        "space after </ (K-RG-4)"
    );
    assert_eq!(p("<a x='1' x='2'/>"), Err(Error::DuplicateAttribute));
    assert_eq!(p("<p:a/>"), Err(Error::UnboundPrefix));
    assert_eq!(p("<a p:x='1'/>"), Err(Error::UnboundPrefix));
    assert_eq!(p("<a/><b/>"), Err(Error::TrailingContent));
    assert_eq!(p("<a/>text"), Err(Error::TrailingContent));
    assert!(matches!(p("text<a/>"), Err(Error::Syntax(_))));
    assert_eq!(p("<a>"), Err(Error::Unterminated));
    assert_eq!(p(""), Err(Error::NoRoot));
    assert!(matches!(p("<a>]]></a>"), Err(Error::Syntax(_))));
    assert!(matches!(p("<a><!-- x -- y --></a>"), Err(Error::Syntax(_))));
    assert!(matches!(p("<a b=1/>"), Err(Error::Syntax(_))));
    assert!(matches!(p("<a b='1'c='2'/>"), Err(Error::Syntax(_))));
    assert!(matches!(p("<a>\u{0}</a>"), Err(Error::Syntax(_))));
    assert!(p("<a xmlns:p='urn:p' p:x='1'/>").is_ok());
}

#[test]
fn limits_hold() {
    let deep = "<a>".repeat(65) + &"</a>".repeat(65);
    assert_eq!(p(&deep), Err(Error::TooDeep));
    let ok = "<a>".repeat(64) + &"</a>".repeat(64);
    assert!(p(&ok).is_ok());
    let wide = format!("<a>{}</a>", "<b/>".repeat(10));
    let small = Limits {
        max_nodes: 5,
        ..Limits::default()
    };
    assert_eq!(parse(&wide, &small), Err(Error::TooManyNodes));
    let attrs: String = (0..65).map(|i| format!(" a{i}='x'")).collect();
    assert_eq!(p(&format!("<a{attrs}/>")), Err(Error::TooManyAttributes));
    assert_eq!(
        p(&format!("<{}/>", "n".repeat(300))),
        Err(Error::NameTooLong)
    );
    let tiny = Limits {
        max_input: 10,
        ..Limits::default()
    };
    assert_eq!(parse("<a>0123456789</a>", &tiny), Err(Error::TooLarge));
}

#[test]
fn escape_round_trips() {
    let s = "a<b>&\"'\u{1}c";
    let doc = format!("<a v=\"{}\">{}</a>", escape(s), escape(s));
    let e = p(&doc).unwrap();
    assert_eq!(e.attr("v"), Some("a<b>&\"'c"));
    assert_eq!(e.text(), "a<b>&\"'c");
}

#[test]
fn mutated_documents_never_panic() {
    let seed = r#"<?xml version="1.0"?><r xmlns="urn:a" xmlns:b="urn:b"><b:c d="1&amp;2">t&#x41;<![CDATA[x]]></b:c><!-- c --><e/></r>"#;
    let mut s: u64 = 0x1234_5678_9abc_def1;
    let mut rnd = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let pieces = [
        "<", ">", "/", "&", ";", "\"", "'", "<!", "]]>", "<?", "-->", "xmlns:", ":", "&#", "\u{e9}",
    ];
    for _ in 0..20_000 {
        let mut d = seed.to_string();
        for _ in 0..(rnd() % 5 + 1) {
            let mut pos = (rnd() as usize) % (d.len() + 1);
            while !d.is_char_boundary(pos) {
                pos -= 1;
            }
            match rnd() % 3 {
                0 => d.insert_str(pos, pieces[(rnd() as usize) % pieces.len()]),
                1 => d.truncate(pos),
                _ => {
                    let mut end = (pos + (rnd() as usize % 4)).min(d.len());
                    while !d.is_char_boundary(end) {
                        end += 1;
                    }
                    d.replace_range(pos..end, "");
                }
            }
        }
        let _ = p(&d);
    }
}

#[test]
fn xs_datetime_round_trip() {
    for u in [0u64, 951_782_400, 1_762_646_400, 4_102_444_799] {
        let s = xs_datetime(u).unwrap();
        assert_eq!(parse_xs_datetime(&s), Some(u), "{s}");
    }
    assert_eq!(
        parse_xs_datetime("2008-01-21T11:30:00"),
        parse_xs_datetime("2008-01-21T11:30:00Z")
    );
    assert_eq!(
        parse_xs_datetime("2008-01-21T12:30:00.123+01:00"),
        parse_xs_datetime("2008-01-21T11:30:00Z")
    );
    for bad in [
        "",
        "2008-01-21",
        "2008-13-01T00:00:00Z",
        "2008-01-21T24:00:00Z",
        "1969-12-31T23:59:59Z",
        "2008-1-21T00:00:00Z",
        "2008-01-21T00:00:00+1:00",
    ] {
        assert_eq!(parse_xs_datetime(bad), None, "{bad}");
    }
}

/// SR-01: each limit takes exactly its value and refuses one more – nodes counted for elements,
/// text and CDATA alike, names, input length.
#[test]
fn limits_hold_exactly_at_the_boundary() {
    let nodes = |n: usize| Limits {
        max_nodes: n,
        ..Limits::default()
    };
    // The root and its children; text and CDATA count like elements.
    for (doc, count) in [
        ("<a><b/><c/></a>", 3),
        ("<a>x<b/>y</a>", 4),
        ("<a><![CDATA[x]]><b/><![CDATA[y]]></a>", 4),
    ] {
        assert!(parse(doc, &nodes(count)).is_ok(), "{doc}");
        assert_eq!(
            parse(doc, &nodes(count - 1)),
            Err(Error::TooManyNodes),
            "{doc}"
        );
    }
    let names = |n: usize| Limits {
        max_name_len: n,
        ..Limits::default()
    };
    assert!(parse("<abcde/>", &names(5)).is_ok());
    assert_eq!(parse("<abcde/>", &names(4)), Err(Error::NameTooLong));
    let input = |n: usize| Limits {
        max_input: n,
        ..Limits::default()
    };
    assert!(parse("<a>0123</a>", &input(11)).is_ok());
    assert_eq!(parse("<a>0123</a>", &input(10)), Err(Error::TooLarge));
}

/// XML 1.0 §2.3: names go on with letters, digits, `-`, `.`, `_` and other numerals; children
/// are picked by local name.
#[test]
fn names_take_every_name_character() {
    let e = p("<a-b.c_d9\u{663}/>").unwrap();
    assert_eq!(e.name, "a-b.c_d9\u{663}");
    for bad in ["<9a/>", "<-a/>", "<.a/>", "<a b/>"] {
        assert!(p(bad).is_err(), "{bad}");
    }
    let e = p("<r><x/><y/><x/></r>").unwrap();
    assert_eq!(e.children_named("x").count(), 2);
    assert_eq!(e.children_named("y").count(), 1);
    assert_eq!(e.children_named("z").count(), 0);
}

/// XML Schema dateTime against independently computed Unix times (leap days, centuries,
/// the last second of year 9999), every zone offset and each field's range.
#[test]
fn xs_datetime_matches_known_instants() {
    for (s, u) in [
        ("1970-01-01T00:00:01Z", 1u64),
        ("2000-02-29T12:34:56Z", 951_827_696),
        ("2024-07-15T08:05:09Z", 1_721_030_709),
        ("2026-12-31T23:59:59Z", 1_798_761_599),
        ("2100-03-01T00:00:00Z", 4_107_542_400),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ] {
        assert_eq!(parse_xs_datetime(s), Some(u), "{s}");
        assert_eq!(xs_datetime(u).as_deref(), Some(s), "{u}");
    }
    assert_eq!(xs_datetime(253_402_300_800), None, "year 10000");
    for (s, u) in [
        ("2008-01-21T11:30:00Z", 1_200_915_000u64),
        ("2008-01-21T11:30:00-05:30", 1_200_934_800),
        ("2008-01-21T11:30:00+14:00", 1_200_864_600),
        ("2008-01-21T11:30:00-14:00", 1_200_965_400),
        ("2008-01-21T11:30:00.5+00:00", 1_200_915_000),
    ] {
        assert_eq!(parse_xs_datetime(s), Some(u), "{s}");
    }
    // A leap second is taken (sec 60); the ranges end exactly at their limits.
    assert!(parse_xs_datetime("2016-12-31T23:59:60Z").is_some());
    assert!(parse_xs_datetime("2008-01-31T23:59:59+14:59").is_some());
    for bad in [
        "2008-01-21T11:30:61Z",
        "2008-01-21T11:60:00Z",
        "2008-01-21T24:00:00Z",
        "2008-01-32T00:00:00Z",
        "2008-00-10T00:00:00Z",
        "2008-01-21T11:30:00+15:00",
        "2008-01-21T11:30:00+01:60",
        "2008-01-21T11:30:00+01:000",
        "2008-01-21T11:30Z",
        "2008-01-21T1:30:00Z",
        "2008-01-21T11:30:00:00Z",
        "10000-01-01T00:00:00Z",
        "2008-01-21-01T00:00:00Z",
    ] {
        assert_eq!(parse_xs_datetime(bad), None, "{bad}");
    }
}

/// Every markup character is escaped, so a value never closes an element or an attribute in
/// either quote style.
#[test]
fn escape_covers_every_markup_character() {
    assert_eq!(escape("<>&\"'x"), "&lt;&gt;&amp;&quot;&apos;x");
}
