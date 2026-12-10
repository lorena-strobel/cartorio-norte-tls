FROM python:3.13-slim

WORKDIR /srv

COPY app/requirements.txt ./app/requirements.txt
RUN pip install --no-cache-dir -r app/requirements.txt

COPY app ./app

ENV DATABASE_PATH=/srv/app/storage/cartorio.db \
    STORAGE_DIR=/srv/app/storage

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
