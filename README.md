# papra for TOS 7 (TerraMaster App Center package)

A TOS 7 Docker application package for papra 26.7.1,
packaged unmodified from the official upstream Docker image.
Official site: https://github.com/papra-hq/papra
Help / documentation: https://github.com/papra-hq/papra
Publisher: fe2131-art

## Package contents

The submitted package (`papra-fe2131art.tar.gz`, attached to this
repository's Releases) contains exactly four files at the root:
`config.ini`, `papra-fe2131art.lang`, `papra-fe2131art.svg` and
`docker-compose.yml`, per Chapter 9 of the TOS 7 Application
Development Guide. This repository holds the package sources
(`src/`), the build script (`build_packages.py`) and the upstream
licence text (`upstream-LICENSE.txt`).

## Privacy policy

Privacy policy: this package stores all application data only in its TOS data folder on this NAS. The packager collects no personal data, and no data is shared with third parties except as stated in the third-party API disclosure below. Data is retained until the user deletes it in the application or uninstalls with data deletion; users can access, correct and delete their data through the application and the NAS file manager, which is also the deletion channel. Security measures: keep the NAS and this application updated and use it on a trusted network as described above. Licence: packaged unmodified from the official upstream Docker image under the AGPL-3.0 licence; the full licence text is in the public source repository (upstream-LICENSE.txt) and all trademarks belong to their owners. Third-party connection disclosure: this package makes no third-party API calls and sends no data off the NAS. Intake emails (OwlRelay), folder ingestion, SMTP/Resend mail sending, S3/Azure document storage and OAuth providers are disabled or unset and only contact outside services if you configure them yourself in a papra.config file in the app data folder. OCR runs locally. No analytics or telemetry. No fixed default credentials: create your account on first visit (first user becomes admin, registration stays open on the LAN) and a random auth secret is generated on first start into data/config/auth-secret.txt in the app data folder. Plain HTTP, trusted LAN only, never expose it to the internet.

## Licence

Upstream licence: AGPL-3.0
(full text in `upstream-LICENSE.txt`). This packaging is not
affiliated with or endorsed by the upstream project; all
trademarks belong to their owners.

## Third-party API disclosure

Third-party connection disclosure: this package makes no third-party API calls and sends no data off the NAS. Intake emails (OwlRelay), folder ingestion, SMTP/Resend mail sending, S3/Azure document storage and OAuth providers are disabled or unset and only contact outside services if you configure them yourself in a papra.config file in the app data folder. OCR runs locally. No analytics or telemetry. No fixed default credentials: create your account on first visit (first user becomes admin, registration stays open on the LAN) and a random auth secret is generated on first start into data/config/auth-secret.txt in the app data folder. Plain HTTP, trusted LAN only, never expose it to the internet.
