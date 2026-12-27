// Wording that depends on the operating system netmon runs on (from /api/status).
export interface OsText { name: string; store: string; prompt: string; capture: string; windows: boolean }

export function osText(os?: string): OsText {
  if (os === 'windows') {
    return {
      name: 'Windows', windows: true,
      store: "current user's Trusted Root Certification Authorities store",
      prompt: 'Windows will show its own security warning that you must confirm.',
      capture: 'Passive capture uses Windows raw sockets (IPv4) and needs an elevated process: run `netmon capture-agent` from PowerShell started as administrator.',
    }
  }
  return {
    name: 'macOS', windows: false,
    store: 'macOS keychain',
    prompt: 'macOS will show its own authentication prompt (password / Touch ID).',
    capture: 'Passive libpcap capture. Needs read access to /dev/bpf* or root.',
  }
}
