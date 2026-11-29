package syslog

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		name, in          string
		pri, fac, sev     int
		host, topics, msg string
	}{
		{"bsd+host", "<30>Nov 28 10:15:02 MikroTik system,info,account: user admin logged in from 10.0.0.5 via winbox",
			30, 3, 6, "MikroTik", "system,info,account", "user admin logged in from 10.0.0.5 via winbox"},
		{"no header", "system,info,account user admin logged in from 10.0.0.5 via ssh",
			-1, -1, 6, "", "system,info,account", "user admin logged in from 10.0.0.5 via ssh"},
		{"host replaced by severity", "<12>Nov 28 10:15:02 warning denied winbox/dude connect from 1.2.3.4",
			12, 1, 4, "", "warning", "denied winbox/dude connect from 1.2.3.4"},
		{"rfc5424", "<34>1 2026-11-28T10:15:02+01:00 rtr1 - - - - system,error: oops",
			34, 4, 2, "rtr1", "system,error", "oops"},
		{"iso", "<14>2026-11-28T10:15:02 rtr2 firewall,info input: in:ether1 src-mac aa:bb",
			14, 1, 6, "rtr2", "firewall,info", "input: in:ether1 src-mac aa:bb"},
		{"single-digit day", "<30>Nov  5 01:02:03 r3 system,info item changed by admin",
			30, 3, 6, "r3", "system,info", "item changed by admin"},
		{"garbage", "hello", -1, -1, -1, "", "", "hello"},
		{"empty", "", -1, -1, -1, "", "", ""},
	}
	for _, c := range cases {
		p := Parse(c.in)
		if p.Pri != c.pri || p.Fac != c.fac || p.Sev != c.sev || p.Host != c.host || p.Topics != c.topics || p.Msg != c.msg {
			t.Errorf("%s: got %+v", c.name, p)
		}
	}
}
