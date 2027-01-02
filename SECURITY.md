# Security policy

## Scope
This repository is experimental. It is not a supported antivirus or endpoint protection
product and must not be deployed as a sole security control.

## Reporting
Please use private GitHub Security Advisories for vulnerabilities where available.
Do not publish exploit details, malware samples, personal data, credentials, or sensitive
system paths in public issues.

## Current known limitations
- Kernel minifilter source is an audit-mode research skeleton and is not signed.
- Filter communication access control and hostile-request validation require review.
- The service does not enforce driver verdicts; the driver marks events audit-only.
- AMSI source is an incomplete COM provider skeleton and does not scan content.
- PPL and ELAM are not implemented.
- Quarantine uses XOR obfuscation, not encryption.
- Hash/rule updates are not yet cryptographically authenticated end-to-end.

## Safe-use requirements
Keep Microsoft Defender enabled. Test only in a disposable VM or isolated test environment.
Do not install/load the driver or register the AMSI provider on a primary device.
