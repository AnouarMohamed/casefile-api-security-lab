# Casefile API Security Lab

An exam case study for **Analyse et sécurisation d’une API REST vulnérable**. The runnable presentation is in [exam/README.md](exam/README.md). It uses Python, FastAPI, Docker Compose, Bruno, and a comparison runner that produces JSON and HTML evidence from observed HTTP responses.

```bash
bash exam/run.sh
```

The exam edition demonstrates three authorization failures and their fixes using a synthetic incident report. It checks that legitimate operations still work. The report and screenshots are generated under `reports/exam/` after a successful run.

The `crates/`, `exploits/`, and older `docs/` directories contain the earlier Rust notes API prototype. Its planned results and templates are historical design material. Use the generated exam evidence for claims about the Python presentation.
