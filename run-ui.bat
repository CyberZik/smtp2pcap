@echo off
if not exist .venv\Scripts\activate.bat (
  echo Virtual environment not found. Run: py -3 -m venv .venv
  exit /b 1
)
call .venv\Scripts\activate.bat
streamlit run app.py
