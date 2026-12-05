@echo off
cd /d "%~dp0"
echo Starting Supply Chain Guardian...
start "" http://localhost:5173
npm run dev
