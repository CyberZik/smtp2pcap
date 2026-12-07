#!/usr/bin/env sh
set -eu
. .venv/bin/activate
exec streamlit run app.py
