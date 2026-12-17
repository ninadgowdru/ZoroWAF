FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Ensure trained model artifact exists at build time
RUN python -m zorowaf.ml.trainer

EXPOSE 8000 8080

CMD ["python", "run.py"]
