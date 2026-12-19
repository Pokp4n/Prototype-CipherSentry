# Bundled UI asset provenance (M7-B.1)

These files are byte-for-byte copies from the CipherSentry M7 design handover v1.0:
- folder `03_Production_Assets`;
- archive SHA-256 `ca7741d4e3430171af681ffc7163cb3d390dc74dc19b38eac6bf5cb2a941b067`;
- the archive's internal manifest verified 109/109 before copying.

They are original, programmatically drawn vectors supplied for this project. They contain no fonts, third-party artwork or active SVG content (script, external references, embedded images or styles).

The 13 assets selected for M7-B.1 are bundled, plus 11 added for the M7-C.2 Learning Centre: the six Sentry poses and five lesson icons (`activity`, `repeat`, `chart`, `file`, `lock`). Illustrations, the PNG logo and the remaining icons are added in the M7 stage that first uses them.

All icons share a single stroke colour, `#A3B6C9`. At runtime, `ciphersentry/ui/assets.py` replaces that colour with a validated design token. The Sentry poses are full-colour illustrations and are drawn unchanged. The files themselves are never modified.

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
| `icons/activity.svg` | `Icons/activity.svg` | 226 | `fd291728f1d8562e4bab2992f5ae39b8fcc8a71a0bc0cdd50a7a0b6fa0cf0b08` |
| `icons/repeat.svg` | `Icons/repeat.svg` | 246 | `b1f30ef7e43f10422804c66e0f0dfbb38c42a14b582c6cc2bd6fb7961890db26` |
| `icons/chart.svg` | `Icons/chart.svg` | 232 | `e3f1862dee080e229035f2d952e84ede85fd7f26843894dd7a7566ee4c19ccde` |
| `icons/file.svg` | `Icons/file.svg` | 246 | `415d38d01d27e81b1af0bcc49083573843e85b521a7f261de3debbe9c13261f8` |
| `icons/lock.svg` | `Icons/lock.svg` | 277 | `29e38d2ee817ec0d0956d30fefbef2ed31ef54a063a5ec46f7100a84dadb7a4f` |
| `mascot/sentry_welcome.svg` | `Mascot/sentry_welcome.svg` | 1132 | `e2c0004087b042abd7121379f6997bea1e20148df21df195d63454d8f128d1c6` |
| `mascot/sentry_teaching.svg` | `Mascot/sentry_teaching.svg` | 1220 | `67f5558f60e66f9155367c9c1bb6819bb02d5590d4fd6b316073710a8b58b9b5` |
| `mascot/sentry_guidance.svg` | `Mascot/sentry_guidance.svg` | 1205 | `0753215260065c6c0ef34d186216f1e12543c775857b45138025ae0a995c89a1` |
| `mascot/sentry_investigating.svg` | `Mascot/sentry_investigating.svg` | 1226 | `fad97fb2498aac7d9ab8103ec05f9beebb0e3ee8878fa5b5b83fe4be2457ecd3` |
| `mascot/sentry_encouragement.svg` | `Mascot/sentry_encouragement.svg` | 1118 | `6e9990f0e07679d3130b9723a37e09ddcc9b9f9d0349a073e3ef33d20bc0e8f3` |
| `mascot/sentry_experiment.svg` | `Mascot/sentry_experiment.svg` | 1190 | `1836a719229de79c494acfc4e3b888573081b768070d8903f9f1b8dc98fa676a` |
