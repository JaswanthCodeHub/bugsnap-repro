@echo off
setlocal
cd /d "%~dp0" || exit /b 1
title BugSnap Dashboard
echo Keep this window open while using BugSnap.
call pnpm.cmd --filter @bugsnap/dashboard dev --open
if errorlevel 1 pause
