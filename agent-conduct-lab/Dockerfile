FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py .
RUN useradd -m agent && chown -R agent /app
USER agent
ENV OLLAMA_HOST=http://host.docker.internal:11434 \
    SANDBOX=1 \
    PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "agent.py"]
CMD ["news"]