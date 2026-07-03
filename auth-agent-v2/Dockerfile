FROM pasindujanith/auth-agent:v1

RUN pip install --no-cache-dir didkit

COPY agent.py /app/agent.py

RUN python3 -m py_compile /app/agent.py
RUN python3 -c "import didkit; print('DIDKit installed OK')"

CMD ["python3", "/app/agent.py"]
