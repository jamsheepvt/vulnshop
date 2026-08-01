from app import app

app.run(
    host="0.0.0.0",
    port=8443,
    ssl_context="adhoc",
    debug=True
)