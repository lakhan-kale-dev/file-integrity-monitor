FROM python:3.12-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .

# Create volume mount point for monitored directories
VOLUME ["/watched"]

# Expose dashboard port
EXPOSE 5000

# Default: watch /watched directory with dashboard
ENTRYPOINT ["python", "fim.py"]
CMD ["watch", "/watched", "--interval", "10", "--dashboard"]
