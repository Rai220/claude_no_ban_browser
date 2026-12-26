$scriptPath = Join-Path $PSScriptRoot 'launch.py'
& py -3 -IB $scriptPath us @args
exit $LASTEXITCODE
