# Bundled UI asset provenance (M7-B.1)

These files are byte-for-byte copies from the CipherSentry M7 design handover v1.0:
- folder `03_Production_Assets`;
- archive SHA-256 `ca7741d4e3430171af681ffc7163cb3d390dc74dc19b38eac6bf5cb2a941b067`;
- the archive's internal manifest verified 109/109 before copying.

They are original, programmatically drawn vectors supplied for this project. They contain no fonts, third-party artwork or active SVG content (script, external references, embedded images or styles).

Only the 13 assets selected for M7-B.1 are bundled. Mascots, illustrations, the PNG logo and the remaining icons are added in the M7 stage that first uses them.

All icons share a single stroke colour, `#A3B6C9`. At runtime, `ciphersentry/ui/assets.py` replaces that colour with a validated design token. The files themselves are never modified.

| Bundled path | Source (design package) | Bytes | SHA-256 |
|---|---|---|---|
| `logo/cipher_shield.svg` | `Logo/cipher_shield.svg` | 449 | `46bf3532866cc2b9612257ab1cf3a4015a0070d3dadcd57e3a477f5f4dd72513` |
| `logo/CipherSentry.ico` | `Logo/CipherSentry.ico` | 50845 | `92b8c594d585eace9ef2062e289b1bda44eb01770c20ab34803090d4667bad4b` |
| `icons/overview.svg` | `Icons/overview.svg` | 384 | `bcae21d0811230d8a3b4dbe50150538a3756336dcecc3b21ce9301c44bbb3ed0` |
| `icons/file_activity.svg` | `Icons/file_activity.svg` | 260 | `431f0d2ca59663139d3bfe9b885157bb24001b4ee51cab1395f14757635c2a05` |
| `icons/security_alerts.svg` | `Icons/security_alerts.svg` | 246 | `7b09a6eb50ef681d777565919819aed716313140b35747d14dd8825db5e8a1cf` |
| `icons/investigation.svg` | `Icons/investigation.svg` | 261 | `8be40be72f126bfce9fd178fca29bebc3650262db9f4516229c37688b76e073d` |
| `icons/learning_centre.svg` | `Icons/learning_centre.svg` | 274 | `a207c2a4560194491a4284647e7f2c7508180f44573cf641f4d45ccbc2814534` |
| `icons/simulation_lab.svg` | `Icons/simulation_lab.svg` | 267 | `d9d700b7dc02739bcb883f6fc4e9936ff81df653a6f51a8b4f5dd1fac82c17e9` |
| `icons/settings.svg` | `Icons/settings.svg` | 308 | `4c7abd5f16849b9a9f5372e715c8bf2c94df22678f23f3dc3cdaaf6cdaf85a30` |
| `icons/shield.svg` | `Icons/shield.svg` | 259 | `c03d2b99863bc4165882a8660380072793a3af6712d370155b389d554598e5a7` |
| `icons/info.svg` | `Icons/info.svg` | 253 | `0f997500793ecc01fd3d497f22e8eabd276996ccada39771c4d7497225e1e916` |
| `icons/warning.svg` | `Icons/warning.svg` | 237 | `2e99c9c246647c018a819e928b5136971a66dc33c83ab171824972920c5cfc82` |
| `icons/check.svg` | `Icons/check.svg` | 248 | `087e4f83d3fd040f5b9077538054d16c4a4ae4a7b4dc9e11eb1c9a988cb6e032` |
