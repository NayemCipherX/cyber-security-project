# Integrate STAR SHIELD AI with a Website

This first integration release is **server-to-server**. Your website backend
calls STAR SHIELD AI. Do not expose private deployment credentials in browser code.

## 1. Deploy your own API

Follow the backend deployment instructions in the main README, or run the API
locally for development. Set `STARSHIELD_API_URL` to your API base URL.

> The current public academic demo API is shared and has no user accounts,
> authentication, or tenant isolation. It stores events in a shared database.
> Do not send production/customer data to it. Self-host until the platform's
> multi-tenant security layer is released.

## 2. Install the Python SDK

```bash
python -m pip install "git+https://github.com/NayemCipherX/cyber-security-project.git#subdirectory=sdk/python"
```

## 3. Read the model schema

```python
from starshield import StarShieldClient
client = StarShieldClient("http://127.0.0.1:5000")
print(client.schema())
```

The schema endpoint reports exact feature names and class labels. A prediction
request must include every required feature as a finite numeric value. The
current network model expects 39 features; it is not a generic website attack detector.

## 4. Submit a prediction from your backend

```python
result = client.predict(features)
if result["is_attack"]:
    # Create an alert for an analyst to review.
    # Do not automatically block a user based only on this prediction.
    print("Review required:", result["prediction"])
```

The API records each prediction in its event database. Events are currently
shared by all callers of the same API instance; tenant isolation is not yet
available.

## Data handling and limitations

- Send only the minimum required numeric features.
- Never send passwords, authentication tokens, raw packet payloads, or unnecessary PII.
- Use HTTPS for remote deployments.
- Apply authentication, authorization, request validation, and abuse protection at your website boundary.
- Predictions can be wrong. Validate with labelled data before operational use.
- This release exposes the existing network-traffic model. Website-specific
  login-abuse, HTTP anomaly, bot, and application-layer detection adapters are future work.
- Prevention endpoints are simulation-only and do not change firewall rules.
