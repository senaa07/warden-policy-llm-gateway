package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func runnerLine(t *testing.T, r runnerResult) []byte {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("noise\n"+resultMarker), append(b, '\n')...)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func execFixture(t *testing.T) (*Manager, *fakeDocker, *fakeStore) {
	t.Helper()
	d, s := newFakeDocker(), newFakeStore()
	d.logOut = runnerLine(t, runnerResult{StdoutB64: b64([]byte("ok")), Files: []ExecFile{{Name: "a.txt", B64: b64([]byte("A"))}}})
	d.logErr = []byte{}
	return &Manager{Docker: d, Store: s}, d, s
}

func req(inputs ...ExecInput) ExecRequest {
	return ExecRequest{RunID: "run1", CallID: "tc_1", Code: "print(1)", Inputs: inputs}
}

func codeSpec(t *testing.T, d *fakeDocker) ContainerSpec {
	t.Helper()
	for _, s := range d.specs {
		if strings.HasPrefix(s.Name, "warden-exec-") {
			return s
		}
	}
	t.Fatal("no code container was created")
	return ContainerSpec{}
}

// A code-exec run gets the locked-down host config, its inputs and code, capped output and no oversized files.
func TestExecRun(t *testing.T) {
	t.Run("host config", func(t *testing.T) {
		m, d, _ := execFixture(t)
		if _, e := m.Exec(t.Context(), req(ExecInput{Name: "v_a", B64: b64([]byte("hello"))})); e != nil {
			t.Fatal(e)
		}
		s := codeSpec(t, d)
		hc, err := DecodeHostConfig(s.HostConfig)
		if err != nil {
			t.Fatal(err)
		}
		if hc.Runtime != "runsc" || !hc.ReadonlyRootfs || hc.Privileged || hc.NanoCPUs != 1_000_000_000 || hc.Memory != 1<<30 ||
			hc.PidsLimit == nil || *hc.PidsLimit != 64 || !reflect.DeepEqual(hc.Tmpfs, map[string]string{"/work": "size=256m"}) ||
			!reflect.DeepEqual([]string(hc.CapDrop), []string{"ALL"}) || !reflect.DeepEqual(hc.SecurityOpt, []string{"no-new-privileges"}) {
			t.Errorf("hardening lost: %+v", hc)
		}
		if hc.LogConfig.Type != "json-file" || hc.LogConfig.Config["max-size"] != "100m" || hc.LogConfig.Config["max-file"] != "1" {
			t.Errorf("log config not pinned: %+v", hc.LogConfig)
		}
		if hc.NetworkMode != "none" || s.Network != "" || len(s.Aliases) != 0 || len(s.ExtraHosts) != 0 {
			t.Errorf("code container must have no network: mode=%q net=%q", hc.NetworkMode, s.Network)
		}
		if len(hc.Binds) != 0 || len(hc.Mounts) != 0 {
			t.Errorf("no bind or mount in HostConfig: %+v", hc)
		}
		if !reflect.DeepEqual(s.Volumes, []VolumeMount{{Name: "wdv-" + strings.TrimPrefix(s.Name, "warden-"), Target: "/in", ReadOnly: true}}) {
			t.Errorf("volumes = %+v", s.Volumes)
		}
		if s.User != "pyexec" || s.Image != testImage || s.WorkDir != "/work" {
			t.Errorf("spec = %+v", s)
		}
		// The helper: same image and hardening, no network, its only mount is the new volume, read-write.
		var helper ContainerSpec
		for _, h := range d.specs {
			if strings.HasPrefix(h.Name, "warden-fill-") {
				helper = h
			}
		}
		if helper.Image != testImage || helper.Network != "" || helper.HostConfig["NetworkMode"] != "none" ||
			len(helper.Volumes) != 1 || helper.Volumes[0].ReadOnly || helper.Volumes[0].Name != s.Volumes[0].Name {
			t.Errorf("helper = %+v", helper)
		}
	})

	t.Run("fills inputs and code", func(t *testing.T) {
		m, d, _ := execFixture(t)
		if _, e := m.Exec(t.Context(), req(ExecInput{Name: "v_a", B64: b64([]byte("hello"))})); e != nil {
			t.Fatal(e)
		}
		var got map[string]string
		for name, raw := range d.copies {
			if !strings.HasPrefix(name, "warden-fill-") {
				continue
			}
			got = map[string]string{}
			tr := tar.NewReader(bytes.NewReader(raw))
			for {
				h, err := tr.Next()
				if err != nil {
					break
				}
				b, _ := io.ReadAll(tr)
				got[h.Name] = string(b)
			}
		}
		if !reflect.DeepEqual(got, map[string]string{"v_a": "hello", codeFile: "print(1)"}) {
			t.Errorf("volume content = %v", got)
		}
	})

	t.Run("caps output", func(t *testing.T) {
		m, d, _ := execFixture(t)
		big := bytes.Repeat([]byte("x"), 3<<20)
		var files []ExecFile
		for i := range 12 {
			files = append(files, ExecFile{Name: "f" + string(rune('a'+i)) + ".txt", B64: b64([]byte("y"))})
		}
		files = append(files, ExecFile{Name: "../escape", B64: b64([]byte("z"))})
		d.logOut = runnerLine(t, runnerResult{StdoutB64: b64(big), StderrB64: b64(big), Files: files})
		res, e := m.Exec(t.Context(), req())
		if e != nil {
			t.Fatal(e)
		}
		so, _ := base64.StdEncoding.DecodeString(res.StdoutB64)
		se, _ := base64.StdEncoding.DecodeString(res.StderrB64)
		if len(so) != StreamCap || len(se) != StreamCap || len(res.Files) != MaxFiles || !res.Truncated {
			t.Errorf("stdout=%d stderr=%d files=%d truncated=%v", len(so), len(se), len(res.Files), res.Truncated)
		}
		for _, f := range res.Files {
			if strings.Contains(f.Name, "..") {
				t.Errorf("unsafe name carried: %q", f.Name)
			}
		}
	})

	t.Run("drops oversized file", func(t *testing.T) {
		m, d, _ := execFixture(t)
		d.logOut = runnerLine(t, runnerResult{Files: []ExecFile{{Name: "big", B64: b64(bytes.Repeat([]byte("z"), FileCap+1))}, {Name: "ok", B64: b64([]byte("1"))}}})
		res, e := m.Exec(t.Context(), req())
		if e != nil || len(res.Files) != 1 || res.Files[0].Name != "ok" || !res.Truncated {
			t.Fatalf("res=%+v err=%v", res, e)
		}
	})
}

// A run cleans up after itself and reports why it was killed.
func TestExecCleanupAndKills(t *testing.T) {
	t.Run("cleans up", func(t *testing.T) {
		check := func(t *testing.T, d *fakeDocker, s *fakeStore, reason string) {
			t.Helper()
			if len(d.sandboxes()) != 0 || len(d.volumes) != 0 {
				t.Errorf("left behind: containers=%v volumes=%v", d.sandboxes(), d.volumes)
			}
			var names []string
			for _, n := range d.removed {
				if strings.HasPrefix(n, "warden-fill-") || strings.HasPrefix(n, "warden-exec-") {
					names = append(names, n)
				}
			}
			if len(names) != 2 || len(d.removedVol) != 1 {
				t.Errorf("removed containers=%v volumes=%v", d.removed, d.removedVol)
			}
			if len(s.execs) != 1 || !s.execs[0].Ended || s.execs[0].Reason != reason {
				t.Errorf("row = %+v", s.execs)
			}
		}
		t.Run("success", func(t *testing.T) {
			m, d, s := execFixture(t)
			if _, e := m.Exec(t.Context(), req()); e != nil {
				t.Fatal(e)
			}
			check(t, d, s, "")
		})
		t.Run("timeout", func(t *testing.T) {
			m, d, s := execFixture(t)
			d.hang = true
			st := s.servers["pyexec"]
			st.Profile.TimeoutMS = 50
			s.servers["pyexec"] = st
			start := time.Now()
			res, e := m.Exec(t.Context(), req())
			if e != nil || res.KilledReason != KilledTimeout {
				t.Fatalf("res=%+v err=%v", res, e)
			}
			if time.Since(start) > 5*time.Second {
				t.Error("wall clock not enforced")
			}
			check(t, d, s, KilledTimeout)
		})
		t.Run("request cancelled mid-run", func(t *testing.T) {
			m, d, s := execFixture(t)
			d.hang = true
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			if _, e := m.Exec(ctx, req()); e == nil || e.Code != CodeReplyLost {
				t.Fatalf("the code was started: want %s, got %v", CodeReplyLost, e)
			}
			check(t, d, s, "")
		})
	})

	t.Run("killed reasons", func(t *testing.T) {
		m, d, _ := execFixture(t)
		d.exit = ExitState{ExitCode: 137, OOMKilled: true}
		d.logOut, d.logErr = []byte(""), []byte("")
		res, e := m.Exec(t.Context(), req())
		if e != nil || res.KilledReason != KilledOOM || res.ExitCode != 137 {
			t.Fatalf("oom: res=%+v err=%v", res, e)
		}
		d.exit = ExitState{}
		d.logOut = runnerLine(t, runnerResult{ExitCode: 1, PidsLimit: true})
		res, e = m.Exec(t.Context(), req())
		if e != nil || res.KilledReason != KilledPids || res.ExitCode != 1 {
			t.Fatalf("pids: res=%+v err=%v", res, e)
		}
	})
}

// Exec validates its request, refuses unpinned images and missing runsc, and is firewall-only with a strict body.
func TestExecRefusals(t *testing.T) {
	t.Run("validation", func(t *testing.T) {
		m, _, _ := execFixture(t)
		good := b64([]byte("x"))
		cases := map[string]ExecRequest{
			"empty code":     {RunID: "r", CallID: "c", Code: ""},
			"long code":      {RunID: "r", CallID: "c", Code: strings.Repeat("a", MaxCodeChars+1)},
			"bad call id":    {RunID: "r", CallID: "../x", Code: "1"},
			"dot name":       {RunID: "r", CallID: "c", Code: "1", Inputs: []ExecInput{{Name: ".code.py", B64: good}}},
			"slash name":     {RunID: "r", CallID: "c", Code: "1", Inputs: []ExecInput{{Name: "../x", B64: good}}},
			"dup name":       {RunID: "r", CallID: "c", Code: "1", Inputs: []ExecInput{{Name: "a", B64: good}, {Name: "a", B64: good}}},
			"bad base64":     {RunID: "r", CallID: "c", Code: "1", Inputs: []ExecInput{{Name: "a", B64: "!!"}}},
			"too many":       {RunID: "r", CallID: "c", Code: "1", Inputs: make([]ExecInput, MaxInputs+1)},
			"inputs too big": {RunID: "r", CallID: "c", Code: "1", Inputs: []ExecInput{{Name: "a", B64: b64(make([]byte, MaxInputBytes+1))}}},
		}
		for name, r := range cases {
			if _, e := m.Exec(t.Context(), r); e == nil || e.Status < 400 || e.Status >= 500 {
				t.Errorf("%s: err = %v", name, e)
			}
		}
	})

	t.Run("unpinned and needs runsc", func(t *testing.T) {
		m, d, s := execFixture(t)
		st := s.servers["pyexec"]
		st.ImageDigest = "unpinned:m2"
		s.servers["pyexec"] = st
		if _, e := m.Exec(t.Context(), req()); e == nil || e.Code != CodeImageNotPinned {
			t.Fatalf("want IMAGE_NOT_PINNED, got %v", e)
		}
		st.ImageDigest = testImage
		s.servers["pyexec"] = st
		d.runtimes = []string{"runc"}
		if _, e := m.Exec(t.Context(), req()); e == nil || e.Code != CodeRuntimeRefused {
			t.Fatalf("want RUNTIME_REFUSED, got %v", e)
		}
		if d.creates != 0 {
			t.Error("container created without a valid pin and runsc")
		}
	})

	t.Run("firewall only, strict body", func(t *testing.T) {
		srv, d, _ := newServer(t, false)
		d.logOut, d.logErr = runnerLine(t, runnerResult{}), []byte{}
		if code, _ := call(t, srv, "api", "POST", "/v1/exec", `{}`); code != 401 {
			t.Errorf("non-firewall caller got %d", code)
		}
		if code, _ := call(t, srv, "firewall", "POST", "/v1/exec", `{"run_id":"r","call_id":"c","code":"1","inputs":[],"Privileged":true}`); code != 400 {
			t.Errorf("unknown field got %d", code)
		}
		code, body := call(t, srv, "firewall", "POST", "/v1/exec", `{"run_id":"r","call_id":"c","code":"1","inputs":[]}`)
		if code != 200 || body["killed_reason"] != "" {
			t.Errorf("got %d %v", code, body)
		}
	})
}
