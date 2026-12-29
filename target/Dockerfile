FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn
COPY app.py wsgi.py ./
RUN useradd -u 10001 -m appuser && mkdir -p /data && chown appuser:appuser /data
USER appuser
ENV NOTES_DB=/data/notes.db
EXPOSE 5000
HEALTHCHECK --interval=5s --timeout=3s --retries=3 CMD python -c \
  "import urllib.request; urllib.request.urlopen('http://localhost:5000/health', timeout=2)" || exit 1
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:5000", "wsgi:app"]
