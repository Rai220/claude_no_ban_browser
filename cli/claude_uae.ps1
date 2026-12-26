$scriptPath = Join-Path $PSScriptRoot 'launch.py'
& py -3 -IB $scriptPath uae @args
exit $LASTEXITCODE
