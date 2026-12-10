# API examples

Use the base URL of your deployed Worker and keep session tokens private.

```bash
curl -X POST https://YOUR-WORKER.workers.dev/api/auth/login \\
  -H 'Content-Type: application/json' \\
  -d '{"username":"pemilik","password":"YOUR_PASSWORD"}'
```

```bash
curl https://YOUR-WORKER.workers.dev/api/devices \\
  -H 'Authorization: Bearer SESSION_TOKEN'
```

```bash
curl -X POST https://YOUR-WORKER.workers.dev/api/devices \\
  -H 'Authorization: Bearer SESSION_TOKEN' \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"Rumah Utama","location":"Ruang keluarga","blynk_base_url":"https://sgp1.blynk.cloud","blynk_token":"BLYNK_TOKEN"}'
```
