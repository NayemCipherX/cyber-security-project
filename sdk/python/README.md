# STAR SHIELD AI — Python SDK

Install from GitHub:

```bash
python -m pip install "git+https://github.com/NayemCipherX/cyber-security-project.git#subdirectory=sdk/python"
```

```python
from starshield import StarShieldClient

client = StarShieldClient("http://127.0.0.1:5000")
print(client.health())
print(client.schema())
# result = client.predict(features)  # complete numeric model feature dictionary
```

The SDK uses Python's standard library and sends data only to the API URL you configure. Keep calls on your server; never embed private configuration in browser JavaScript.

The hosted academic demo API is shared and has no tenant isolation. Do not send real customer, personal, confidential, or production security data to it. Self-host the API until authentication, per-project keys, tenant isolation, and durable storage are implemented and reviewed.
