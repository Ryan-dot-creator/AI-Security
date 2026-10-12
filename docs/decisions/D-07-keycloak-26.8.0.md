# D-07 — Pin Keycloak 26.8.0
**Date:** 2026-10-12 · **Status:** Accepted · **Affects:** FR-90

Keycloak **26.8.0** (Maven Central `org.keycloak:keycloak-quarkus-dist`, published 2026-10-01, SHA-1
`0733c575b7e162a0cf3ff7e658702ac4775b3f6c`). Local runs use the distribution on Java 21
(`infra/scripts/keycloak-local.sh`, which verifies the checksum); AWS runs the image of the same version
(`infra/compose`). Fallback if a 26.8 defect blocks progress: 26.7.5.
