# Casefile API Security Lab

An exam case study for **Analyse et sécurisation d’une API REST vulnérable**. The runnable presentation is in [exam/README.md](exam/README.md). It uses Python, FastAPI, Docker Compose, Bruno, Nix, and GitHub Actions. The comparison runner produces JSON and HTML evidence from observed HTTP responses.

```bash
bash exam/reproduce.sh
```

The exam edition demonstrates six security findings and their fixes using synthetic incident reports. It checks that legitimate operations still work. A successful run generates JSON, HTML, screenshots, and a SHA-256 manifest under `reports/exam/`.

The `crates/`, `exploits/`, and older `docs/` directories contain the earlier Rust notes API prototype. Its planned results and templates are historical design material. Use the generated exam evidence for claims about the Python presentation.
