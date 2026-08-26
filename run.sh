#!/bin/bash
cd /root/work/vulnsentinel
source /root/.venv-cg/bin/activate
exec /root/.venv-cg/bin/uvicorn app.main:app --host 127.0.0.1 --port 8186
