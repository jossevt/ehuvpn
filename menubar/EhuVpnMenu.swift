// Icono de ehuvpn en la barra de menús (arriba a la derecha).
//
// Lo lanza fortivpn (como tu usuario) cuando la VPN queda conectada. Cada 2 s
// lee el fichero de estado; si desaparece o el proceso de la VPN ya no existe,
// la app se cierra sola: el icono solo está mientras hay conexión.
//
// Uso: EhuVpnMenu ORDEN_DOWN...   (la orden que para la VPN, se ejecuta con sudo)
// Compilar: swiftc -O -o build/EhuVpnMenu menubar/EhuVpnMenu.swift

import AppKit

let stateFile = ProcessInfo.processInfo.environment["EHUVPN_STATE"] ?? "/var/run/fortivpn.json"
let logFile = "/var/log/ehuvpn.log"
let downCommand = Array(CommandLine.arguments.dropFirst())

func loadState() -> [String: Any]? {
    guard let data = FileManager.default.contents(atPath: stateFile),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    return obj
}

/// kill(pid, 0): 0 si existe; EPERM si existe pero es de root (nuestro caso).
func alive(_ pid: Int) -> Bool {
    kill(pid_t(pid), 0) == 0 || errno == EPERM
}

func elapsed(since t: Double) -> String {
    let s = Int(Date().timeIntervalSince1970 - t)
    let h = s / 3600, m = (s % 3600) / 60
    return h > 0 ? "\(h) h \(m) min" : "\(m) min \(s % 60) s"
}

@discardableResult
func run(_ path: String, _ args: [String]) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return -1 }
    p.waitUntilExit()
    return p.terminationStatus
}

func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

final class StatusMenu: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    let menu = NSMenu()
    var lastStatus = ""
    var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.delegate = self
        item.menu = menu
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            self?.poll()
        }
    }

    func setIcon(_ status: String) {
        let ok = status == "conectada"
        let img = NSImage(systemSymbolName: ok ? "lock.shield.fill" : "exclamationmark.shield",
                          accessibilityDescription: "ehuvpn \(status)")
        img?.isTemplate = true                     // se adapta a modo claro/oscuro
        item.button?.image = img
        item.button?.appearsDisabled = !ok         // atenuado mientras reconecta
        item.button?.toolTip = "ehuvpn: \(status)"
    }

    func poll() {
        guard let s = loadState(), let pid = s["pid"] as? Int, alive(pid) else {
            NSApp.terminate(nil)                   // VPN desconectada -> fuera icono
            return
        }
        let status = s["status"] as? String ?? "conectada"
        if status != lastStatus {
            setIcon(status)
            lastStatus = status
        }
    }

    // El menú se rehace cada vez que se abre, con datos frescos.
    func menuWillOpen(_ m: NSMenu) {
        m.removeAllItems()
        guard let s = loadState() else { return }
        func info(_ text: String) {
            let it = NSMenuItem(title: text, action: nil, keyEquivalent: "")
            it.isEnabled = false
            m.addItem(it)
        }
        let status = s["status"] as? String ?? "conectada"
        info("ehuvpn: \(status == "conectada" ? "conectada" : "reconectando…")")
        info("IP \(s["local_ip"] as? String ?? "?")  ·  \(s["ifname"] as? String ?? "?")")
        if let started = s["started"] as? Double, started > 0 {
            info("Activa desde hace \(elapsed(since: started))")
        }
        if let dns = s["dns"] as? [String], !dns.isEmpty {
            info("DNS \(dns.joined(separator: ", "))")
        }
        info(s["half_defaults"] as? Bool == true ? "Todo el tráfico por la VPN" : "Túnel parcial")
        m.addItem(.separator())
        let log = NSMenuItem(title: "Ver log", action: #selector(openLog), keyEquivalent: "l")
        log.target = self
        m.addItem(log)
        if !downCommand.isEmpty {
            let down = NSMenuItem(title: "Desconectar", action: #selector(disconnect), keyEquivalent: "d")
            down.target = self
            m.addItem(down)
        }
    }

    @objc func openLog() {
        run("/usr/bin/open", ["-a", "Console", logFile])
    }

    @objc func disconnect() {
        item.button?.appearsDisabled = true
        let cmd = downCommand
        DispatchQueue.global().async {
            // 1) sin contraseña si está la regla de `ehuvpn instalar`
            if run("/usr/bin/sudo", ["-n"] + cmd) == 0 { return }
            // 2) si no, macOS pide la contraseña de administrador
            let shell = cmd.map(shellQuote).joined(separator: " ")
            let script = "do shell script \"\(shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges"
            run("/usr/bin/osascript", ["-e", script])
        }
        // poll() cerrará la app cuando desaparezca el fichero de estado
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)                // sin icono en el Dock
let delegate = StatusMenu()
app.delegate = delegate
app.run()
