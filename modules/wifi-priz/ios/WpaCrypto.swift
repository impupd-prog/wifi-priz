import Foundation
import CommonCrypto

/// Низкоуровневые крипто-примитивы WPA/WPA2.
///
/// - PMK  = PBKDF2-HMAC-SHA1(password, SSID, 4096, 32)
/// - PMKID = Truncate(HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA || SA), 16)
/// - PTK  = PRF-512(PMK, "Pairwise key expansion", min(AA,SPA)||max(AA,SPA)||min(AN,SN)||max(AN,SN))
/// - MIC  = HMAC-SHA1-128(KCK, eapol[0 ..< len-8])
enum WpaCrypto {

    // MARK: - PBKDF2

    /// PBKDF2-HMAC-SHA1 через CommonCrypto.
    static func pbkdf2(password: Data, salt: Data, rounds: Int, keyLength: Int) -> Data? {
        var derived = [UInt8](repeating: 0, count: keyLength)
        let status = salt.withUnsafeBytes { saltBuf -> Int32 in
            password.withUnsafeBytes { pwdBuf -> Int32 in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pwdBuf.bindMemory(to: Int8.self).baseAddress, password.count,
                    saltBuf.bindMemory(to: UInt8.self).baseAddress, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                    UInt32(rounds),
                    &derived, keyLength
                )
            }
        }
        guard status == kCCSuccess else { return nil }
        return Data(derived)
    }

    /// PMK из пароля и SSID (WPA2: 4096 итераций, SHA-1).
    static func pmk(password: String, ssid: String) -> Data? {
        pbkdf2(password: Data(password.utf8),
               salt: Data(ssid.utf8),
               rounds: 4096,
               keyLength: 32)
    }

    // MARK: - HMAC

    static func hmacSHA1(key: Data, data: Data) -> Data {
        var result = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        key.withUnsafeBytes { keyBuf in
            data.withUnsafeBytes { dataBuf in
                CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1),
                       keyBuf.bindMemory(to: Int8.self).baseAddress, key.count,
                       dataBuf.bindMemory(to: UInt8.self).baseAddress, data.count,
                       &result)
            }
        }
        return Data(result)
    }

    /// PRF-n (IEEE 802.11) на базе HMAC-SHA1. Используется для вывода PTK.
    static func prf(key: Data, label: String, data: Data, outLength: Int) -> Data {
        var out = Data()
        var counter: UInt8 = 0
        while out.count < outLength {
            counter += 1
            var input = Data(label.utf8)
            input.append(contentsOf: [counter])
            input.append(data)
            out.append(hmacSHA1(key: key, data: input))
        }
        return out.prefix(outLength)
    }

    // MARK: - PMKID

    /// Проверка кандидата против PMKID (opportunistic PMKID из wpa_supplicant / hcxdump).
    /// - Parameters:
    ///   - pmkid: 16 байт, полученный от точки доступа
    ///   - bssid: MAC точки доступа (AA == SA)
    static func checkPMKID(password: String, ssid: String, pmkid: Data, bssid: Data) -> Bool {
        guard let pmk = pmk(password: password, ssid: ssid) else { return false }
        // SPA — произвольный STA MAC: в PMKID-атаке используется фиксированный.
        let spa = Data([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
        var input = Data("PMK Name".utf8)
        input.append(bssid)   // AA
        input.append(spa)     // SPA
        input.append(bssid)   // SA
        let computed = hmacSHA1(key: pmk, data: input).prefix(16)
        return Data(computed) == pmkid
    }

    // MARK: - PTK / MIC

    /// Производный PTK из PMK и nonces.
    static func ptk(pmk: Data, aa: Data, spa: Data, anonce: Data, snonce: Data) -> Data {
        let minMac = aa <= spa ? aa : spa
        let maxMac = aa <= spa ? spa : aa
        let minNonce = anonce <= snonce ? anonce : snonce
        let maxNonce = anonce <= snonce ? snonce : anonce

        var seed = Data()
        seed.append(minMac)
        seed.append(maxMac)
        seed.append(minNonce)
        seed.append(maxNonce)

        return prf(key: pmk, label: "Pairwise key expansion", data: seed, outLength: 64)
    }

    /// Проверка MIC 4-way handshake (WPA2/CCMP: KCK = первые 16 байт PTK).
    static func checkMIC(ptk: Data, eapolFrame: Data, micFromFrame: Data) -> Bool {
        guard eapolFrame.count >= 8 else { return false }
        let kck = ptk.prefix(16)
        let body = eapolFrame.prefix(eapolFrame.count - 8)   // без MIC + key id
        let computed = hmacSHA1(key: Data(kck), data: Data(body)).prefix(16)
        return Data(computed) == micFromFrame
    }
}

extension Data {
    /// Сравнение без учёта регистра/пробелов для hex-строк.
    static func fromHex(_ hex: String) -> Data? {
        var cleaned = hex.replacingOccurrences(of: ":", with: "")
                            .replacingOccurrences(of: "-", with: "")
                            .replacingOccurrences(of: " ", with: "")
                            .trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("0x") || cleaned.hasPrefix("0X") { cleaned.removeFirst(2) }
        if cleaned.count % 2 != 0 { return nil }
        var data = Data(capacity: cleaned.count / 2)
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let next = cleaned.index(index, offsetBy: 2)
            guard let byte = UInt8(cleaned[index ..< next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }

    /// MAC-адрес в каноническом виде.
    var macString: String {
        map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}
