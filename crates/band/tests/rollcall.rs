mod common;

use common::{Host, eventually, hosts, line_about, members, stdout};
use tempfile::TempDir;

#[test]
fn every_member_answers_a_roll_call_from_any_host() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts.each_ref().map(|host| host.run(&members));

    for from in &hosts {
        let output = from.ask("rollcall", &[]);
        let text = stdout(&output);
        assert!(output.status.success(), "{text}");

        for host in &hosts {
            let answer = if std::ptr::eq(host, from) {
                " this host"
            } else {
                " answered "
            };
            assert!(line_about(&text, host).contains(answer), "{text}");
        }
    }
}

#[test]
fn a_dead_member_is_reported_and_the_others_still_answer() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [_first, _second, third] = hosts.each_ref().map(|host| host.run(&members));
    drop(third);

    let output = hosts[0].ask("rollcall", &[]);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        line_about(&text, &hosts[1]).contains(" answered "),
        "{text}"
    );
    assert!(
        line_about(&text, &hosts[2]).contains(" unanswered "),
        "{text}"
    );
}

#[test]
fn a_host_outside_the_band_gets_no_answer() {
    let dir = TempDir::new().unwrap();
    let [member, stranger]: [Host; 2] = hosts(&dir);
    let real = members(&dir, "members", &[&member]);
    let forged = members(&dir, "forged", &[&member, &stranger]);
    let _member = member.run(&real);
    let _stranger = stranger.run(&forged);

    eventually("the stranger is told why", || {
        let output = stranger.ask("rollcall", &[]);
        let text = stdout(&output);
        assert!(!output.status.success(), "{text}");
        assert!(
            line_about(&text, &member).contains(" unanswered "),
            "{text}"
        );

        // On a slow machine the refusal can come too late the first time.
        text.contains("not a member").then_some(())
    });
}

#[test]
fn a_restarted_host_keeps_its_id_and_answers_again() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _first = hosts[0].run(&members);
    // Killing the daemon leaves its socket file behind for the next one.
    drop(hosts[1].run(&members));
    let _second = hosts[1].run(&members);

    let output = hosts[0].ask("rollcall", &[]);
    assert!(output.status.success(), "{}", stdout(&output));
}
