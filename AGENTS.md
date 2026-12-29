# AGENTS.md

Guía para agentes que trabajan en este repositorio. Es público: no escribas en código, commits, issues, PRs ni
documentación secretos, datos de entornos reales o detalles de vulnerabilidades (ver `SECURITY.md`).

## Qué es

Monorepo TypeScript (ESM, workspaces de npm) de Acceso Nostr, con un harness de interoperabilidad en Rust.

| Ruta | Contenido |
|---|---|
| `packages/` | SDK y librerías |
| `services/` | Servicios |
| `apps/` | Clientes web, CLI y generador de llaves |
| `tests/` | Interoperabilidad, navegador y comprobaciones del repositorio |
| `deploy/`, `infra/` | Despliegue y contenedores |
| `docs/` | Arquitectura, ADR, threat models, guías |

Lee antes de cambiar: `README.md`, `docs/architecture.md` y el ADR de la zona que tocas (`docs/adr/`).

## Comandos

Node 22 (`.nvmrc`).

```bash
npm ci --no-audit --no-fund
npm run typecheck
npm test                 # o: npx vitest run <ruta> para lo afectado
npm run lint:claims      # texto visible para usuarios
node scripts/backlog.mjs --check
node scripts/traceability.mjs --check
npx tsx scripts/disclosures.ts --check
npx tsx scripts/maturity.ts --check
npx tsx scripts/openapi.ts --check
```

No hay script `lint` genérico. Las pruebas que requieren Postgres, emuladores, Docker o navegador dependen del
entorno (ver `.github/workflows/ci.yml`): declara en el PR lo que no corriste.

## Ramas y PRs

- Trabaja en una rama `agent/*` o `feat/*` creada desde `origin/agentic-dev`; el PR va contra `agentic-dev`.
- La promoción a `main` la decide una persona. No hagas push directo ni force-push a ramas compartidas.
- No apruebes ni fusiones tus propios PRs.
- Un PR, un cambio. Completa la plantilla de PR.

## Requieren revisión humana

Las rutas de `.github/CODEOWNERS`. No las cambies salvo que la tarea lo pida expresamente.

## Reglas del código

- Contratos (API, eventos, formatos persistidos): cambios aditivos y compatibles, con pruebas. No inventes APIs ni
  esquemas; la referencia es el código y `docs/openapi/`.
- No edites a mano archivos o bloques generados (`docs/backlog/`, `docs/status.md`,
  `docs/requirements-traceability.md`, `docs/disclosures.md`, bloques `<!-- status:start -->` y
  `<!-- maturity:start -->`): regenéralos con su script.
- Sin afirmaciones absolutas de privacidad en texto de usuario.
- En workflows, fija cada acción por SHA de 40 caracteres con la versión en un comentario y verifica el checksum de
  toda herramienta descargada (`tests/scripts/supply-chain.test.ts`).
- No renombres los jobs de `ci.yml`: `scripts/release-gate.mjs` depende de sus identificadores.
- Nunca versiones `.env`, llaves ni certificados o llaves privadas. Usa `.env.example` con valores de ejemplo.
