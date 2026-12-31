package packages

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func source(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

func TestAB20_ServiceHardening(t *testing.T) {
	for _, role := range []string{"controller", "relay"} {
		t.Run(role, func(t *testing.T) {
			unit := string(source(t, "deploy/systemd/zedhub-"+role+".service"))
			for _, line := range []string{
				"User=root", "Group=root", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
				"StateDirectory=zedhub/" + role, "StateDirectoryMode=0700", "UMask=0077",
				"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
				"NoNewPrivileges=yes", "RestrictNamespaces=yes", "ProtectKernelTunables=yes",
				"ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
				"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "RestrictRealtime=yes",
				"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "LimitCORE=0",
				"KillSignal=SIGTERM", "KillMode=control-group", "WantedBy=multi-user.target",
			} {
				if !strings.Contains("\n"+unit, "\n"+line+"\n") {
					t.Errorf("missing %s", line)
				}
			}
			for _, denied := range []string{"DeviceAllow=", "AF_NETLINK", "ReadWritePaths=", "zedhub/agent", "AmbientCapabilities="} {
				if strings.Contains(unit, denied) {
					t.Errorf("unexpected %s", denied)
				}
			}
			if role == "controller" {
				for _, line := range []string{"EnvironmentFile=/etc/zedhub/controller.env", "ExecStart=/usr/bin/zedhub-controller serve $ZEDHUB_CONTROLLER_OPTIONS"} {
					if !strings.Contains(unit, line+"\n") {
						t.Errorf("missing %s", line)
					}
				}
			} else {
				for _, line := range []string{"ExecStart=/usr/bin/zedhub-relay --config /etc/zedhub/relay.json", "ExecReload=/bin/sh -c 'kill -HUP $MAINPID'"} {
					if !strings.Contains(unit, line+"\n") {
						t.Errorf("missing %s", line)
					}
				}
			}
		})
	}
}

// AB-22: the backup run has no network and writes only below the state folders.
func TestAB22_BackupUnits(t *testing.T) {
	unit := string(source(t, "deploy/systemd/zedhub-controller-backup.service"))
	for _, line := range []string{
		"Type=oneshot", "User=root", "ConditionPathExists=/etc/zedhub/backup-recipients.txt",
		"ExecStart=/usr/bin/zedhub-controller admin backup $ZEDHUB_BACKUP_OPTIONS",
		"StateDirectory=zedhub/controller zedhub/backups", "StateDirectoryMode=0700", "UMask=0077",
		"CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateNetwork=yes",
		"RestrictAddressFamilies=AF_UNIX", "LimitCORE=0",
	} {
		if !strings.Contains("\n"+unit, "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	if strings.Contains(unit, "[Install]") || strings.Contains(unit, "identity") {
		t.Error("the run must be started by the timer and must not know an identity")
	}
	timer := string(source(t, "deploy/systemd/zedhub-controller-backup.timer"))
	for _, line := range []string{"OnCalendar=daily", "Persistent=true", "WantedBy=timers.target"} {
		if !strings.Contains(timer, line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
}

func TestAB21_ControllerEnvironmentOnlyOptionsAndPaths(t *testing.T) {
	data := string(source(t, "deploy/package/controller.env"))
	want := "ZEDHUB_CONTROLLER_OPTIONS=\"--db /var/lib/zedhub/controller/controller.db --pepper-file /etc/zedhub/controller.pepper --tls-cert /etc/zedhub/controller.crt --tls-key /etc/zedhub/controller.key --listen 127.0.0.1:8443 --controller-id controller.example.invalid\""
	var settings []string
	for _, line := range strings.Split(data, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			settings = append(settings, line)
		}
	}
	if len(settings) != 1 || settings[0] != want {
		t.Fatal("controller.env must contain only the reviewed options and paths")
	}
	for _, flag := range []string{"--db", "--pepper-file", "--tls-cert", "--tls-key", "--listen", "--controller-id"} {
		if !strings.Contains(data, "# "+flag+": ") {
			t.Errorf("missing explanation for %s", flag)
		}
	}
}

func TestAB20_MaintainerScriptsDoNotChangeHostPolicyOrState(t *testing.T) {
	for _, name := range []string{"postinstall", "preremove", "postremove"} {
		data := string(source(t, "deploy/package/"+name+".sh"))
		if !strings.HasPrefix(data, "#!/bin/sh\n") {
			t.Errorf("%s is not POSIX sh", name)
		}
		var commands []string
		for _, line := range strings.Split(data, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "printf ") {
				commands = append(commands, line)
			}
		}
		data = strings.Join(commands, "\n")
		for _, denied := range []string{"rm ", "useradd", "groupadd", "adduser", "addgroup", "chmod", "chown", "resolv.conf", "iptables", "nft ", "enable ", "start "} {
			// try-restart is allowed; starting an inactive service is not (ADR-222).
			if strings.Contains(strings.ReplaceAll(data, "try-restart ", ""), denied) {
				t.Errorf("%s contains forbidden action %q", name, denied)
			}
		}
	}
}

func TestPackageScriptSyntaxAndToolPin(t *testing.T) {
	setup := string(source(t, "scripts/setup.sh"))
	for _, pin := range []string{"nfpm)", "github.com/goreleaser/nfpm/v2)", "github.com/goreleaser/nfpm/v2/cmd/nfpm)", "v2.49.2)"} {
		if !strings.Contains(setup, pin) {
			t.Errorf("setup.sh lacks %s", pin)
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is required for shell syntax checks")
	}
	for _, name := range []string{"scripts/setup.sh", "scripts/build-all.sh", "scripts/package.sh", "deploy/package/postinstall.sh", "deploy/package/preremove.sh", "deploy/package/postremove.sh"} {
		cmd := exec.Command(bash, "-n", filepath.ToSlash(filepath.Join("..", "..", name)))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s syntax: %v\n%s", name, err, out)
		}
	}
}

func TestMaintainerScriptLifecycle(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is required for POSIX maintainer-script tests")
	}
	for _, tc := range []struct {
		name, script, args, want string
	}{
		{"deb_install", "postinstall", "configure", "daemon-reload\n"},
		{"rpm_install", "postinstall", "1", "daemon-reload\n"},
		{"deb_upgrade", "postinstall", "configure 0.0.0", "daemon-reload\ntry-restart zedhubd.service\n"},
		{"rpm_upgrade", "postinstall", "2", "daemon-reload\ntry-restart zedhubd.service\n"},
		{"deb_remove", "preremove", "remove", "stop zedhubd.service\ndisable zedhubd.service\n"},
		{"rpm_remove", "preremove", "0", "stop zedhubd.service\ndisable zedhubd.service\n"},
		{"deb_old_upgrade", "preremove", "upgrade 1.0.0", ""},
		{"rpm_old_upgrade", "preremove", "1", ""},
		{"purge", "postremove", "purge", "daemon-reload\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\nexit 1\n"
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			script := bytes.ReplaceAll(source(t, "deploy/package/"+tc.script+".sh"), []byte("@SERVICE@"), []byte("zedhubd.service"))
			script = bytes.ReplaceAll(script, []byte("@UNITS@"), []byte("zedhubd.service"))
			script = bytes.ReplaceAll(script, []byte("@STATE@"), []byte("agent"))
			file := filepath.Join(dir, "script.sh")
			if err := os.WriteFile(file, script, 0o600); err != nil {
				t.Fatal(err)
			}
			// Let Bash convert C:/ paths before constructing its colon-separated PATH.
			args := []string{"-c", `cd -- "$1" || exit; PATH="$PWD:$PATH"; export PATH; shift; exec /bin/sh "$@"`, "maintainer-test", filepath.ToSlash(dir), filepath.ToSlash(file)}
			cmd := exec.Command(bash, append(args, strings.Fields(tc.args)...)...)
			cmd.Env = append(os.Environ(), "CALLS="+filepath.ToSlash(filepath.Join(dir, "calls")))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("script must tolerate systemctl failure: %v\n%s", err, out)
			}
			got, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("calls = %q, want %q", got, tc.want)
			}
		})
	}
}
