### Flutter / mobile (OWASP MASVS)
- The APK / IPA is public: no secrets in Dart code, `--dart-define`, `assets/` or a bundled `.env`.
  Privileged calls (payments, admin, LLM APIs) go through a backend that verifies the user's token.
- Tokens and keys go in `flutter_secure_storage`, never `SharedPreferences`, plain Hive / Isar / sqflite or files.
- HTTPS only: no `usesCleartextTraffic="true"`, no `NSAllowsArbitraryLoads`, never a `badCertificateCallback`
  that returns `true`. Disable `print` / `debugPrint` / Dio `LogInterceptor` output outside `kDebugMode`.
- Release builds use `--obfuscate --split-debug-info`, R8 (`isMinifyEnabled = true`) and a release signing key
  kept out of git (`key.properties`, `*.jks`).
- Every new Firestore collection / Storage path gets deny-by-default rules with emulator tests; every new
  Supabase table gets RLS. Enforce App Check. `service_role` and Admin SDK keys exist only on the server.
- Deep-link and WebView input is untrusted: validate parameters, allow-list navigation, keep WebView JavaScript off
  unless needed.
