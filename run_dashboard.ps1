# Launch the Streamlit dashboard (http://localhost:8501)
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
& "$root\.venv\Scripts\streamlit.exe" run "$root\app\Home.py" `
    --server.port 8501 `
    --server.headless true `
    --browser.gatherUsageStats false
