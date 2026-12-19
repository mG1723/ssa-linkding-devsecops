# Pipeline DevSecOps – linkding v1.46.2

Pipeline CI/CD em Jenkins com análise de segurança automática e Security Gates, aplicado ao
[linkding](https://github.com/sissbruecker/linkding) v1.46.2 (Segurança de Software e Aplicacional, Parte II).

## 1. Visão geral

O pipeline (`Jenkinsfile`) executa, por esta ordem:

| Stage                              | Ferramenta                     | O que verifica                                                                                            |
| ---------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------- |
| Checkout                           | Git                            | Obtém o código e limpa o workspace                                                                      |
| Inject fault (demo)                | script                         | Só com `INJECT_FAULT=true`: injeta código inseguro e um segredo falso para provar que o gate bloqueia |
| SAST – Bandit                     | Bandit                         | Vulnerabilidades no código Python (`bookmarks/`)                                                       |
| Unit tests – pytest               | pytest (em contentor)          | Suite de testes do linkding (`bookmarks/tests`); qualquer falha bloqueia o build                        |
| SCA / Secrets / Config – Trivy fs | Trivy                          | Dependências vulneráveis, segredos e misconfigurations no código-fonte                                 |
| Build image                        | Docker                         | Constrói a imagem `linkding-under-test:1.46.2` (`docker/default.Dockerfile`, target `linkding`)    |
| Image scan + SBOM                  | Trivy                          | CVEs na imagem (SO + pacotes Python) e SBOM CycloneDX                                                     |
| Deploy test instance               | Docker                         | Arranca a imagem na rede `ci-net` e espera pelo `/health`                                             |
| DAST – ZAP baseline               | OWASP ZAP                      | Análise passiva da aplicação em execução                                                             |
| Security Gate                      | `devsecops/security/gate.py` | Aplica a política e as exceções e decide PASS / UNSTABLE / FAIL                                        |

Os relatórios são arquivados como artefactos de cada build (`reports/**`).

## 2. Security Gate

O gate lê os relatórios do Bandit, Trivy (fs e imagem) e ZAP, aplica `devsecops/security/policy.yml`
e as exceções ainda válidas em `devsecops/security/exceptions.yml`.

| Resultado | Código de saída | Efeito no Jenkins                                      |
| --------- | ----------------- | ------------------------------------------------------ |
| PASS      | 0                 | Build verde                                            |
| UNSTABLE  | 10                | Build amarelo: requer revisão ou aceitação de risco |
| FAIL      | 1                 | Build vermelho: bloqueado                              |

Política (resumo):

- **Bandit:** FAIL com severidade HIGH e confiança HIGH; UNSTABLE com MEDIUM e HIGH.
- **Trivy (vulnerabilidades):** só conta as que têm correção disponível; CRITICAL → FAIL, HIGH → UNSTABLE.
- **Trivy (segredos):** qualquer segredo → FAIL.
- **Trivy (misconfig):** CRITICAL → FAIL, HIGH → UNSTABLE.
- **ZAP:** High → FAIL, Medium → UNSTABLE.
- **Fail closed:** se um relatório obrigatório não existir, o resultado é FAIL.
- **Exceções:** cada exceção tem motivo, aprovador, data de aprovação e validade (`expires`).
  Depois dessa data deixa de se aplicar e o gate volta a falhar.

## 3. Pré-requisitos

- Docker Engine com Docker Compose v2 (testado com Docker CLI 29.x).
- Acesso à Internet (imagens base, base de dados do Trivy, imagem do ZAP).
- Porta `8080` livre.
- O Jenkins usa o `docker.sock` do host para construir e lançar contentores; use apenas num ambiente de teste.
- Cerca de 15–25 minutos para o primeiro build (downloads e cache fria).

## 4. Instalação

```bash
git clone https://github.com/mG1723/ssa-linkding-devsecops.git
cd ssa-linkding-devsecops/devsecops

cp .env.example .env
# edite .env e defina JENKINS_ADMIN_USER e JENKINS_ADMIN_PASSWORD

docker compose up -d --build
```

O Jenkins fica em [http://localhost:8080](http://localhost:8080). Entre com as credenciais definidas no `.env`.

A configuração é toda automática (Configuration as Code, `devsecops/jenkins/casc.yaml`):
utilizador administrador, plugins (`devsecops/jenkins/plugins.txt`) e o job `linkding-secure-pipeline`,
que lê o `Jenkinsfile` da branch `master` deste repositório. Não é preciso configurar nada manualmente.

A imagem do Jenkins (`devsecops/jenkins/dockerfile`) inclui Docker CLI, Bandit, Trivy 0.77.0 e PyYAML.
O ZAP corre como contentor separado lançado pelo próprio pipeline.

> O job faz clone de `https://github.com/mG1723/ssa-linkding-devsecops.git` sem credenciais,
> por isso o repositório tem de estar público (ou ser configurada uma credencial no job).

## 5. Executar o pipeline

### Build limpo (resultado esperado: amarelo, UNSTABLE)

1. Abra o job **linkding-secure-pipeline**.
2. Clique em **Build with Parameters**, deixe `INJECT_FAULT` **desligado** e clique em **Build**.
3. Resultado esperado: **UNSTABLE** (amarelo). Existem achados HIGH/MEDIUM que exigem revisão e as
   exceções registadas cobrem os CRITICAL aceites.

### Build bloqueado (resultado esperado: vermelho, FAIL)

1. **Build with Parameters** com `INJECT_FAULT` **ligado**.
2. O pipeline injeta `bookmarks/demo_bad.py` (injeção de comandos, `shell=True`) e `bookmarks/demo_secret.txt`
   (token falso, montado em runtime e nunca guardado no repositório).
3. Resultado esperado: **FAIL** (vermelho), com o gate a bloquear por Bandit e por segredo detetado pelo Trivy.

## 6. Relatórios

Em cada build, **Build Artifacts** contém:

| Ficheiro                   | Origem                                                           |
| -------------------------- | ---------------------------------------------------------------- |
| `bandit.json`            | SAST                                                             |
| `junit.xml`              | Resultados dos testes unitários                                 |
| `trivy-fs.json`          | SCA, segredos e misconfig do código                             |
| `trivy-image.json`       | CVEs da imagem                                                   |
| `sbom.cdx.json`          | SBOM CycloneDX                                                   |
| `zap.json`, `zap.html` | DAST                                                             |
| `gate-summary.json`      | Decisão do gate, com todos os achados e as exceções aplicadas |

O resumo do gate também aparece no **Console Output**, no stage *Security Gate*.

## 7. Gerir exceções de risco

Edite `devsecops/security/exceptions.yml`. Cada entrada exige:

```yaml
- tool: trivy            # bandit | trivy | zap
  id: CVE-XXXX-YYYY      # regra ou CVE
  reason: >              # justificação técnica
  approved_by: "Nome"
  approved_on: "AAAA-MM-DD"
  expires: "AAAA-MM-DD"  # depois desta data a exceção deixa de se aplicar
```

## 8. Estrutura do repositório

```
Jenkinsfile                          definição do pipeline
docker/default.Dockerfile            imagem do linkding analisada
devsecops/
  docker-compose.yml                 Jenkins + rede ci-net
  .env.example                       credenciais do Jenkins (copiar para .env)
  jenkins/                           Dockerfile, plugins.txt e casc.yaml do Jenkins
  security/policy.yml                política dos Security Gates
  security/exceptions.yml            exceções de risco com validade
  security/gate.py                   implementação do gate
  tests/test.Dockerfile              imagem descartável para correr o pytest
  demo/faulty/                       ficheiro usado pela demonstração de falha
```

## 9. Limitações

- O ZAP baseline é uma análise **passiva**: não faz ataques ativos nem testa fluxos autenticados.
- O Bandit gera falsos positivos (por exemplo `mark_safe`, MD5 usado como identificador) que exigem triagem manual.
- O Trivy só deteta vulnerabilidades já publicadas e com correção conhecida; não encontra falhas de lógica
  nem de autorização.
- Nenhuma destas ferramentas substitui revisão de código nem testes de segurança manuais.

## 10. Limpeza

```bash
cd devsecops
docker compose down -v      # remove também os volumes do Jenkins e a cache do Trivy
```
