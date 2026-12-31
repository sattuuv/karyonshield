# Karyon Shield demo site — shield.karyonailabs.org

Cloudflare Worker `karyon-shield` (KV namespace `karyon-shield-assets` holds
the workflow screenshots, served at `/assets/*.jpg`).

Build: `node scripts/build-site.mjs` produces `site/worker.mjs` (local,
screenshots embedded) and `site/worker-deploy.mjs` (deploy bundle, HTML
embedded, screenshots from KV). The simulator and scanner run the real
engine/scanner code, bundled in — no mock verdicts.

Screenshots in `site/assets/` are real captures of this demo (simulator
block, scanner masked-key finding, install), per the Karyon global rule:
animation + flowchart + real workflow screenshots, never fake UI.
