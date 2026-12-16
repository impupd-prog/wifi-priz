import Foundation

/// Разбор .pcap / .pcapng и извлечение EAPOL-кадров 4-way handshake.
enum PcapParser {

    struct EapolMessage {
        var isMessage2: Bool          // M2: содержит MIC и SNonce
        var isMessage1: Bool          // M1: содержит ANonce
        var sourceMac: Data           // 6 байт (адрес отправителя кадра)
        var destMac: Data
        var anonce: Data?             // 32 байта
        var snonce: Data?             // 32 байта
        var mic: Data?                // 16 байт
        var raw: Data                 // полный EAPOL кадр
        var descriptorType: UInt8     // 2 = TKIP, 3 = CCMP
    }

    struct Handshake {
        var ssid: String
        var apMac: Data
        var staMac: Data
        var anonce: Data
        var snonce: Data
        var mic: Data
        var rawM2: Data
        var descriptorType: UInt8
    }

    // MARK: - Точка входа

    /// Извлекает handshake из pcap-файла. Возвращает nil, если handshake не найден.
    static func extractHandshake(fileURL: URL) -> Handshake? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        let frames = readFrames(data: data)
        var messages: [EapolMessage] = []
        for frame in frames {
            if let eapol = parseEapol(frame: frame) {
                messages.append(eapol)
            }
        }
        return assemble(messages: messages)
    }

    // MARK: - Форматы контейнеров

    private static func readFrames(data: Data) -> [Data] {
        let bytes = [UInt8](data)
        guard bytes.count > 24 else { return [] }

        let magicLE = bytes[0..<4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let magicBE = bytes[3..<0].isEmpty ? 0 : 0   // заглушка, вычислим ниже

        // classic pcap: d4 c3 b2 a1 (LE) или a1 b2 c3 d4 (BE)
        if bytes[0] == 0xD4 && bytes[1] == 0xC3 && bytes[2] == 0xB2 && bytes[3] == 0xA1 {
            return readClassicPcap(bytes: bytes, littleEndian: true)
        }
        if bytes[0] == 0xA1 && bytes[1] == 0xB2 && bytes[2] == 0xC3 && bytes[3] == 0xD4 {
            return readClassicPcap(bytes: bytes, littleEndian: false)
        }
        // pcapng: 0A 0D 0D 0A
        if bytes[0] == 0x0A && bytes[1] == 0x0D && bytes[2] == 0x0D && bytes[3] == 0x0A {
            return readPcapNg(bytes: bytes)
        }
        _ = magicLE
        _ = magicBE
        return []
    }

    private static func readClassicPcap(bytes: [UInt8], littleEndian: Bool) -> [Data] {
        func u32(_ offset: Int) -> UInt32 {
            guard offset + 4 <= bytes.count else { return 0 }
            if littleEndian {
                return UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8)
                     | (UInt32(bytes[offset + 2]) << 16) | (UInt32(bytes[offset + 3]) << 24)
            }
            return (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16)
                 | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
        }

        let linkType = Int(u32(20))
        var frames: [Data] = []
        var offset = 24
        while offset + 16 <= bytes.count {
            let inclLen = Int(u32(offset + 8))
            let start = offset + 16
            guard start + inclLen <= bytes.count, inclLen > 0 else { break }
            frames.append((linkType: linkType, payload: Data(bytes[start ..< start + inclLen])))
            offset = start + inclLen
        }
        return frames.compactMap { stripLinkHeader(linkType: $0.linkType, payload: $0.payload) }
    }

    private static func readPcapNg(bytes: [UInt8]) -> [Data] {
        var frames: [Data] = []
        var linkTypes: [Int] = []
        var offset = 0
        while offset + 12 <= bytes.count {
            let blockType = UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8)
                              | (UInt32(bytes[offset + 2]) << 16) | (UInt32(bytes[offset + 3]) << 24)
            let totalLen = Int(UInt32(bytes[offset + 4]) | (UInt32(bytes[offset + 5]) << 8)
                              | (UInt32(bytes[offset + 6]) << 16) | (UInt32(bytes[offset + 7]) << 24))
            guard totalLen >= 12, offset + totalLen <= bytes.count else { break }

            switch blockType {
            case 0x00000001: // Interface Description Block
                let linkType = Int(UInt32(bytes[offset + 8]) | (UInt32(bytes[offset + 9]) << 8)
                                   | (UInt32(bytes[offset + 10]) << 16) | (UInt32(bytes[offset + 11]) << 24))
                linkTypes.append(linkType)
            case 0x00000006: // Enhanced Packet Block
                let interfaceId = Int(UInt32(bytes[offset + 8]) | (UInt32(bytes[offset + 9]) << 8)
                                      | (UInt32(bytes[offset + 10]) << 16) | (UInt32(bytes[offset + 11]) << 24))
                let capturedLen = Int(UInt32(bytes[offset + 16]) | (UInt32(bytes[offset + 17]) << 8)
                                       | (UInt32(bytes[offset + 18]) << 16) | (UInt32(bytes[offset + 19]) << 24))
                let start = offset + 28
                guard start + capturedLen <= bytes.count else { break }
                let linkType = interfaceId < linkTypes.count ? linkTypes[interfaceId] : 1
                if let payload = stripLinkHeader(linkType: linkType, payload: Data(bytes[start ..< start + capturedLen])) {
                    frames.append(payload)
                }
            default:
                break
            }
            offset += totalLen
        }
        return frames
    }

    /// Убирает транспортный заголовок, оставляя кадр 802.11 (или EAPOL для Ethernet).
    private static func stripLinkHeader(linkType: Int, payload: Data) -> Data? {
        let bytes = [UInt8](payload)
        switch linkType {
        case 1:            // Ethernet
            return payload
        case 105:           // IEEE 802.11 (raw)
            return payload
        case 127:           // Radiotap
            guard bytes.count > 4 else { return nil }
            let headerLen = Int(UInt16(bytes[2]) | (UInt16(bytes[3]) << 8))
            guard headerLen > 0, bytes.count > headerLen else { return nil }
            return Data(bytes[headerLen...])
        default:
            return payload
        }
    }

    // MARK: - Разбор 802.11 / EAPOL

    private static func parseEapol(frame: Data) -> EapolMessage? {
        let bytes = [UInt8](frame)
        guard bytes.count > 40 else { return nil }

        // Ethernet-кадр (DLT 1): EtherType 0x888E
        if bytes.count >= 18 {
            let etherType = (UInt16(bytes[12]) << 8) | UInt16(bytes[13])
            if etherType == 0x888E {
                let ethSrc = Data(bytes[6 ..< 12])
                let ethDst = Data(bytes[0 ..< 6])
                return parseEapolPayload(Data(bytes[14...]), src: ethSrc, dst: ethDst)
            }
            if etherType == 0x0800 { return nil }   // IPv4 — не EAPOL
        }

        // 802.11 data frame
        let frameControl = UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
        let type = (frameControl >> 2) & 0x3
        let subtype = (frameControl >> 4) & 0xF
        guard type == 2 else { return nil }              // только data frames
        let protectedBit = (frameControl >> 6) & 0x1
        if protectedBit == 1 { return nil }              // зашифровано — не разобрать

        let toDS = (frameControl >> 8) & 0x1
        let fromDS = (frameControl >> 9) & 0x1
        let hasQoS = (subtype == 8 || subtype == 0xB)
        let addressCount = (toDS == 1 && fromDS == 1) ? 4 : 3

        var headerLength = 24
        if addressCount == 4 { headerLength += 6 }
        if hasQoS { headerLength += 2 }
        guard bytes.count > headerLength + 8 else { return nil }

        // адреса: addr1 (RA), addr2 (TA), addr3
        func mac(_ index: Int) -> Data {
            let start = 4 + index * 6
            guard start + 6 <= bytes.count else { return Data(repeating: 0, count: 6) }
            return Data(bytes[start ..< start + 6])
        }
        let addr1 = mac(0)
        let addr2 = mac(1)
        let addr3 = mac(2)

        // LLC/SNAP
        var payloadOffset = headerLength
        guard bytes.count > payloadOffset + 8 else { return nil }
        let llcIsSnap = bytes[payloadOffset] == 0xAA && bytes[payloadOffset + 1] == 0xAA
                         && bytes[payloadOffset + 2] == 0x03
        if llcIsSnap {
            let etherType = (UInt16(bytes[payloadOffset + 6]) << 8) | UInt16(bytes[payloadOffset + 7])
            guard etherType == 0x888E else { return nil }
            payloadOffset += 8
        }

        let src = addr2.count == 6 ? addr2 : Data()
        let dst = addr1.count == 6 ? addr1 : Data()
        return parseEapolPayload(Data(bytes[payloadOffset...]), src: src, dst: dst)
    }

    private static func parseEapolPayload(_ eapol: Data, src: Data?, dst: Data?) -> EapolMessage? {
        let bytes = [UInt8](eapol)
        guard bytes.count >= 4 else { return nil }
        let eapolType = bytes[1]
        guard eapolType == 3 else { return nil }        // Key message
        let bodyLength = (Int(bytes[2]) << 8) | Int(bytes[3])
        let total = min(bytes.count, 4 + bodyLength)
        guard total >= 66 else { return nil }            // нужен key descriptor + MIC

        let keyInfo = (UInt16(bytes[44]) << 8) | UInt16(bytes[45])   // 4 (заголовок) + 8 (replay) + 32 (nonce)
        let descriptorType = UInt8(keyInfo & 0x7)
        let hasMIC = (keyInfo & 0x0100) != 0
        let nonce = Data(bytes[12 ..< 44])               // replay(8) + nonce(32)
        let mic = Data(bytes[48 ..< 64])                 // key MIC (16 байт)

        // M1 (от AP) содержит ANonce и не содержит MIC; M2 (от STA) содержит SNonce и MIC.
        let isMessage1 = !hasMIC && descriptorType != 0
        let isMessage2 = hasMIC

        return EapolMessage(
            isMessage2: isMessage2,
            isMessage1: isMessage1,
            sourceMac: src ?? Data(),
            destMac: dst ?? Data(),
            anonce: isMessage1 ? nonce : nil,
            snonce: isMessage2 ? nonce : nil,
            mic: hasMIC ? mic : nil,
            raw: Data(bytes[0 ..< total]),
            descriptorType: descriptorType
        )
    }

    // MARK: - Сборка handshake

    private static func assemble(messages: [EapolMessage]) -> Handshake? {
        for m1 in messages where m1.isMessage1 {
            for m2 in messages where m2.isMessage2 {
                guard let anonce = m1.anonce, let snonce = m2.snonce, let mic = m2.mic else { continue }
                // M1 от AP (src=AP), M2 от STA (src=STA)
                guard m1.sourceMac.count == 6, m2.sourceMac.count == 6 else { continue }
                if m1.sourceMac == m2.sourceMac { continue }   // не может быть один и тот же
                return Handshake(
                    ssid: "",
                    apMac: m1.sourceMac,
                    staMac: m2.sourceMac,
                    anonce: anonce,
                    snonce: snonce,
                    mic: mic,
                    rawM2: m2.raw,
                    descriptorType: m2.descriptorType
                )
            }
        }
        return nil
    }
}
