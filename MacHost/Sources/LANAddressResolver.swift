import Foundation
import Darwin

enum LANAddressResolver {
    struct Interface: Equatable {
        let name: String
        let ip: String
    }

    /// One usable IPv4 address on this Mac, as listed in the "Address in QR"
    /// picker (this fork).
    struct Candidate: Equatable, Hashable {
        let interface: String
        let ip: String

        /// Tailscale, WireGuard, ZeroTier and most other VPNs (virtual private
        /// networks) appear on macOS as tunnel interfaces (see `isTunnel`), or
        /// use the 100.64.0.0/10 carrier-grade NAT (network address
        /// translation) range that Tailscale assigns.
        var isVPN: Bool {
            LANAddressResolver.isTunnel(interface) || LANAddressResolver.isCGNAT(ip)
        }

        var label: String {
            isVPN ? "\(ip) — VPN (\(interface))" : "\(ip) — \(interface)"
        }
    }

    /// Most VPN addresses a pairing QR carries next to the LAN address.
    static let maxVPNAddresses = 3

    /// UserDefaults key for the address the user picked for the QR code.
    /// Absent means automatic (primaryIPv4).
    static let pairingHostDefaultsKey = "wireless.pairingHost"

    /// Returns the first non-loopback, non-link-local IPv4 address from `getifaddrs`,
    /// preferring `en0` (typical Wi-Fi / Ethernet) when present.
    static func primaryIPv4() -> String? {
        primary(in: ipv4Interfaces())
    }

    /// The Mac's addresses on VPN tunnels (Tailscale, WireGuard, a company
    /// VPN…), for a tablet that cannot reach the LAN address: on another
    /// network, or on a Wi-Fi that keeps its clients apart.
    static func vpnIPv4s() -> [String] {
        vpnAddresses(in: ipv4Interfaces())
    }

    static func primary(in interfaces: [Interface]) -> String? {
        if let en0 = interfaces.first(where: { $0.name == "en0" }) { return en0.ip }
        if let enN = interfaces.first(where: { $0.name.hasPrefix("en") }) { return enN.ip }
        return interfaces.first?.ip
    }

    /// Tunnel addresses other than the primary one, in interface order, no repeats.
    static func vpnAddresses(in interfaces: [Interface]) -> [String] {
        let primary = primary(in: interfaces)
        var seen = Set<String>()
        return interfaces
            .filter { isTunnel($0.name) && $0.ip != primary && seen.insert($0.ip).inserted }
            .prefix(maxVPNAddresses)
            .map(\.ip)
    }

    /// The QR's extra addresses (`alt`) when `host` is the address in the QR:
    /// this Mac's VPN addresses other than `host`. With the picker on
    /// Automatic or a LAN address, the tablet goes direct on the same Wi-Fi and
    /// through the VPN elsewhere. With a VPN address picked, that address is
    /// tried first and only other VPN addresses follow it.
    static func altHosts(forQRHost host: String, in interfaces: [Interface]) -> [String] {
        vpnAddresses(in: interfaces).filter { $0 != host }
    }

    /// Interface names macOS gives VPN tunnels: utun (Tailscale, WireGuard,
    /// most VPN apps), ipsec and ppp (built-in VPN types), tun/tap, plus wg
    /// and zt (WireGuard and ZeroTier set-ups that name their own interfaces;
    /// this fork's addition).
    static func isTunnel(_ name: String) -> Bool {
        ["utun", "ipsec", "ppp", "tun", "tap", "wg", "zt"].contains { name.hasPrefix($0) }
    }

    /// Every up, non-loopback, non-link-local IPv4 address with its interface.
    static func ipv4Interfaces() -> [Interface] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return [] }
        defer { freeifaddrs(ifaddrPtr) }

        var interfaces: [Interface] = []
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            if let addr = cur.pointee.ifa_addr {
                let family = addr.pointee.sa_family
                if (flags & IFF_UP) != 0,
                   (flags & IFF_LOOPBACK) == 0,
                   family == sa_family_t(AF_INET) {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let rc = getnameinfo(
                        addr,
                        socklen_t(addr.pointee.sa_len),
                        &host, socklen_t(host.count),
                        nil, 0,
                        NI_NUMERICHOST
                    )
                    if rc == 0, let ip = String(validatingUTF8: host),
                       !isLoopback(ip), !isLinkLocal(ip) {
                        interfaces.append(Interface(name: String(cString: cur.pointee.ifa_name), ip: ip))
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return interfaces
    }

    /// Every non-loopback, non-link-local IPv4 address that is up, LAN first,
    /// for the "Address in QR" picker.
    static func allIPv4() -> [Candidate] {
        candidates(in: ipv4Interfaces())
    }

    /// `interfaces` as picker entries: no repeats, LAN before VPN, discovery
    /// order otherwise.
    static func candidates(in interfaces: [Interface]) -> [Candidate] {
        var candidates: [Candidate] = []
        for interface in interfaces {
            let candidate = Candidate(interface: interface.name, ip: interface.ip)
            if !candidates.contains(candidate) { candidates.append(candidate) }
        }
        return candidates.filter { !$0.isVPN } + candidates.filter { $0.isVPN }
    }

    /// The address to put in the pairing QR code: the user's pick when it is
    /// still present on this Mac (for example the Tailscale address), else
    /// the primary LAN address.
    static func pairingIPv4(defaults: UserDefaults = .standard) -> String? {
        let chosen = defaults.string(forKey: pairingHostDefaultsKey) ?? ""
        if chosen == customPairingHostTag {
            let custom = (defaults.string(forKey: customPairingHostDefaultsKey) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !custom.isEmpty { return custom }
        } else if !chosen.isEmpty, allIPv4().contains(where: { $0.ip == chosen }) {
            return chosen
        }
        return primaryIPv4()
    }

    /// Picker value meaning "use the address typed in the custom field".
    static let customPairingHostTag = "custom"
    /// A typed address or host name for the QR code, such as a Tailscale
    /// MagicDNS name, or a VPN address this Mac can't see on its own interfaces.
    static let customPairingHostDefaultsKey = "wireless.pairingHostCustom"

    /// 100.64.0.0/10 — Tailscale's address range.
    static func isCGNAT(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        return parts[0] == 100 && (64...127).contains(parts[1])
    }

    static func isLoopback(_ ip: String) -> Bool {
        ip == "127.0.0.1" || ip == "::1" || ip.hasPrefix("127.")
    }

    static func isLinkLocal(_ ip: String) -> Bool {
        ip.hasPrefix("169.254.")
    }
}
