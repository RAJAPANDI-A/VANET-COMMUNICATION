ECPP-CLAS VANET Security System
================================
Efficient Certificateless Conditional Privacy-Preserving
Aggregate Signature — Pure Java, secp256k1, No External Libraries

HOW TO RUN IN INTELLIJ IDEA
────────────────────────────
1. Open IntelliJ → File → Open → select the vanet_v4 folder
2. Wait for indexing to finish
3. Right-click src/Main.java → Run 'Main.main()'
4. Or use Run → Edit Configurations → Main class: Main

RUN MODES
─────────
• java Main          → interactive terminal menu
• java Main auto     → automatic pipeline (8 vehicles, 3 malicious)
• java Main web      → web server on http://localhost:8080

PROJECT STRUCTURE
─────────────────
src/
  Main.java              ← entry point (terminal menu)
  WebServer.java         ← web UI server
  dos/DoSGuard.java      ← DoS prevention (PoW, rate limiting)
  phase1/TrustedAuthority.java     ← TA setup: α, Ppub
  phase2/RegistrationPhase.java    ← Vehicle registration: PIDi, pski
  phase3/KeySigningPhase.java      ← Key gen + signing: ski, pki, Φi
  phase4/VerificationPhase.java    ← Batch verification: D&C algorithm
  phase5/OutputPhase.java          ← Evaluation metrics
  utils/ECCUtils.java              ← secp256k1 + H() hash function
  utils/ECPoint.java               ← Elliptic curve point

HASH FUNCTION NOTE
──────────────────
A single standard hash H() with domain separation replaces H1/H2/H3/H4:
  H("REG", point)              — registration DH masking
  H("PID", alpha, Si, Ti)      — pseudonym generation
  H("PSK", PIDi, Ri, Ppub)     — partial key binding
  H("SIG", PIDi, msg, pki, Wi, Ti) — signing/verification
