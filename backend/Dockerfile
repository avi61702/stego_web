FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    build-essential cmake pkg-config \
    libopencv-dev libssl-dev libzstd-dev libcurl4-openssl-dev nlohmann-json3-dev ffmpeg \
    && rm -rf /var/lib/apt/lists/*

COPY main.cpp CMakeLists.txt ./
RUN mkdir build && cd build && cmake .. && make && cp steganography /app/ && cd /app && rm -rf build main.cpp CMakeLists.txt
RUN chmod +x /app/steganography

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app /app/app
COPY celery_worker.py /app/

ENV PYTHONPATH=/app
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]