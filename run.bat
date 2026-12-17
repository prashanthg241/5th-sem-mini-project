@echo off
setlocal

cd /d "%~dp0"

if not exist "venv\Scripts\uvicorn.exe" (
    echo [ERROR] Virtual environment not found at "%~dp0venv".
    echo Please create the venv and install dependencies first ^(see README.md^).
    pause
    exit /b 1
)

if not exist "venv\Scripts\streamlit.exe" (
    echo [ERROR] Streamlit not found in "%~dp0venv\Scripts".
    echo Please install dependencies into the venv first ^(see README.md^).
    pause
    exit /b 1
)

echo ============================================
echo  Starting PrivRAG-HR
echo ============================================
echo.

curl -sf http://127.0.0.1:11434/api/tags >nul 2>&1
if errorlevel 1 (
    echo [WARN] Ollama does not appear to be running on http://127.0.0.1:11434.
    echo        Start Ollama ^(e.g. "ollama serve"^) for LLM answers to work.
    echo.
)

netstat -ano | findstr ":8000 " | findstr "LISTENING" >nul 2>&1
if errorlevel 1 (
    echo [1/2] Starting FastAPI Backend on http://127.0.0.1:8000 ...
    start "PrivRAG-HR Backend" /D "%~dp0" cmd /k "venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000"
    timeout /t 3 /nobreak >nul
) else (
    echo [1/2] FastAPI Backend already running on http://127.0.0.1:8000 ^(skipping duplicate start^).
)

netstat -ano | findstr ":8501 " | findstr "LISTENING" >nul 2>&1
if errorlevel 1 (
    echo [2/2] Starting Streamlit UI on http://localhost:8501 ...
    echo       Close the Backend window when finished to stop the API server.
    echo.
    "venv\Scripts\streamlit.exe" run app/ui.py --server.port 8501
) else (
    echo [2/2] Streamlit UI already running on http://localhost:8501.
    start "" "http://localhost:8501"
)

endlocal
