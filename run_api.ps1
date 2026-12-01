# Launch the FastAPI backend (http://127.0.0.1:8000/docs)
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
& "$root\.venv\Scripts\uvicorn.exe" api.main:app --host 127.0.0.1 --port 8000
