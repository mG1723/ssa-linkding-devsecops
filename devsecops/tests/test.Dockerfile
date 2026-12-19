# Imagem usada só para correr a suite de testes unitários do linkding (pytest).
# Não é a imagem que vai para o scan/deploy: é descartável.
FROM python:3.13.7-slim-trixie

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_PREFERENCE=system \
    PYTHONDONTWRITEBYTECODE=1

RUN pip install --no-cache-dir uv==0.8.13

WORKDIR /app

# Dependências primeiro (camada em cache entre builds).
# uwsgi não é preciso para os testes e exigiria compilador.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --group dev --no-install-package uwsgi --no-install-project

COPY . .
RUN mkdir -p data/assets data/favicons data/previews

# Testes unitários/integração (sem e2e, que precisam de browser).
CMD ["uv", "run", "--frozen", "--no-sync", "pytest", "bookmarks/tests", "-n", "auto", "-q", "-p", "no:cacheprovider", "--junitxml=/tmp/junit.xml"]