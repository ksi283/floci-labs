# Image công cụ cho bootstrap và test (chỉ cần boto3). Mã nguồn được mount từ repository khi chạy, không COPY vào image.
FROM python:3.12-slim
RUN pip install --no-cache-dir boto3==1.44.17
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /work
