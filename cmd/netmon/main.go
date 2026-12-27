// netmon: local network traffic and API monitor for macOS.
package main

import (
	"fmt"
	"os"
)

const usage = `netmon - local network traffic and API monitor (macOS)

Usage: netmon <command> [flags]

Commands:
  start               run the monitor (dashboard, proxy, packet capture)
  open                open the running dashboard in your browser (signs in)
  status              show the state of a running instance
  doctor              diagnose permissions, interfaces, certificate and proxy setup
  interfaces          list network interfaces and which would be captured
  proxy enable        point the macOS system proxy at netmon (asks for approval)
  proxy disable       restore the original system proxy settings
  proxy restore       restore the original settings from disk (works after a crash)
  https enable|disable   turn HTTPS interception on or off
  ca generate         create the local CA (nothing is trusted yet)
  ca install          add the CA to your login keychain as trusted (macOS asks you)
  ca uninstall        remove the CA from the keychain
  ca delete           delete the CA files (also run 'ca uninstall' first)
  ca path             print the CA certificate path
  sessions list       list recorded sessions
  export              export a recorded session (jsonl, json, csv, har)
  capture-agent       privileged packet-capture helper (run with sudo)
  version

Global flags (most commands): --data <dir> (default ./data or $NETMON_DATA)
Run 'netmon <command> -h' for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "start":
		err = cmdStart(args)
	case "open":
		err = cmdOpen(args)
	case "status":
		err = cmdStatus(args)
	case "doctor":
		err = cmdDoctor(args)
	case "interfaces":
		err = cmdInterfaces(args)
	case "proxy":
		err = cmdProxy(args)
	case "https":
		err = cmdHTTPS(args)
	case "ca":
		err = cmdCA(args)
	case "sessions":
		err = cmdSessions(args)
	case "export":
		err = cmdExport(args)
	case "capture-agent":
		err = cmdAgent(args)
	case "proxy-watchdog":
		err = cmdWatchdog(args)
	case "version", "--version", "-v":
		fmt.Println("netmon", versionString())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
