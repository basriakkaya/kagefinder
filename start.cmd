@echo off
rem KageFinder: cift tiklayarak baslatir ve paneli tarayicida acar.
rem Double-click to build, start and open the panel.
call "%~dp0kagefinder.cmd" start
if errorlevel 1 pause
