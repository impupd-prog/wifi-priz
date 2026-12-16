Pod::Spec.new do |s|
  s.name           = 'WifiPriz'
  s.version        = '1.0.0'
  s.summary        = 'WiFi Priz native module'
  s.description    = 'Nearby WiFi scanning and WPA2 key derivation (PMKID / 4-way handshake) on-device.'
  s.license        = 'MIT'
  s.author         = 'WiFi Priz'
  s.homepage       = 'https://example.invalid/wifi-priz'
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.source_files = '**/*.{h,m,mm,swift,hpp,cpp}'
end
