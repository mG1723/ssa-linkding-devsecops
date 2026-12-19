pipeline {
  agent any
  options { timestamps(); timeout(time: 60, unit: 'MINUTES') }
  parameters {
    booleanParam(name: 'INJECT_FAULT', defaultValue: false,
                 description: 'Injeta falhas de demonstração (código inseguro + segredo falso) para provar que o Security Gate bloqueia')
  }
  environment {
    IMG     = 'linkding-under-test:1.46.2'
    NET     = 'ci-net'
    // TODO: fixar a versão exata depois de confirmar com: docker run --rm ghcr.io/zaproxy/zaproxy:stable zap.sh -version
    ZAP_IMG = 'ghcr.io/zaproxy/zaproxy:stable'
  }
  stages {
    stage('Checkout') {
      steps {
        checkout scm
        // remove ficheiros nao versionados (ex.: restos do INJECT_FAULT de um build anterior)
        sh 'git clean -fdq && rm -rf reports && mkdir reports'
      }
    }

    stage('Inject fault (demo)') {
      when { expression { params.INJECT_FAULT } }
      steps {
        // Código inseguro (Bandit B602) + segredo falso montado em runtime
        // (nunca fica no repositório, para não accionar o push protection do GitHub)
        sh '''
          mkdir -p bookmarks
          cp devsecops/demo/faulty/demo_bad.py bookmarks/demo_bad.py
          printf 'token = "%s%s"\\n' 'ghp_' '0123456789abcdefghijklmnopqrstuvwxyz' > bookmarks/demo_secret.txt
        '''
      }
    }

    stage('Static analysis') {
      parallel {
        stage('SAST - Bandit') {
          steps {
            sh 'bandit -r bookmarks -x bookmarks/tests -f json -o reports/bandit.json || true'
          }
        }
        stage('Unit tests - pytest') {
          steps {
            // Falha o build se algum teste falhar (sem "|| true").
            // O contentor é criado sem montar o workspace (o Jenkins corre em contentor),
            // por isso o relatório é copiado com docker cp.
            sh '''
              docker build -f devsecops/tests/test.Dockerfile -t linkding-tests .
              docker rm -f linkding-tests 2>/dev/null || true
              set +e
              docker run --name linkding-tests linkding-tests
              rc=$?
              set -e
              docker cp linkding-tests:/tmp/junit.xml reports/junit.xml || true
              docker rm -f linkding-tests
              exit $rc
            '''
          }
        }
        stage('SCA/Secrets/Config - Trivy fs') {
          steps {
            sh '''
              trivy fs --scanners vuln,secret,misconfig \
                --skip-dirs devsecops,docs,reports \
                --format json --output reports/trivy-fs.json . || true
            '''
          }
        }
      }
    }

    stage('Build image') {
      steps {
        // --target linkding = imagem padrão do projeto (a mesma que sissbruecker/linkding:latest).
        // A variante linkding-plus descarrega o uBlock da API do GitHub durante o build (não fixado, sujeito a rate limit).
        sh 'docker build -f docker/default.Dockerfile --target linkding -t $IMG .'
      }
    }

    stage('Image scan + SBOM') {
      steps {
        sh 'trivy image --format json --output reports/trivy-image.json $IMG || true'
        sh 'trivy image --format cyclonedx --output reports/sbom.cdx.json $IMG || true'
      }
    }

    stage('Deploy test instance') {
      steps {
        sh '''
          docker rm -f linkding-test 2>/dev/null || true
          docker run -d --name linkding-test --network $NET \
            -e LD_SUPERUSER_NAME=admin -e LD_SUPERUSER_PASSWORD=ci-only-password $IMG
          for i in $(seq 1 40); do
            if curl -fs http://linkding-test:9090/health >/dev/null; then
              echo "linkding pronto"; exit 0
            fi
            sleep 5
          done
          echo "linkding nao arrancou a tempo"; docker logs linkding-test; exit 1
        '''
      }
    }

    stage('DAST - ZAP baseline') {
      steps {
        // O ZAP exige /zap/wrk montado. Como o Jenkins fala com o Docker do anfitrião pelo socket,
        // um -v com pasta do workspace apontaria para um caminho que não existe no anfitrião;
        // por isso usa-se um volume nomeado e depois docker cp para trazer os relatórios.
        sh '''
          docker rm -f zap 2>/dev/null || true
          docker volume rm -f zapwrk >/dev/null 2>&1 || true
          docker volume create zapwrk
          docker run --rm --user root -v zapwrk:/zap/wrk $ZAP_IMG chmod -R a+rwx /zap/wrk
          docker run --name zap --network $NET -v zapwrk:/zap/wrk $ZAP_IMG \
            zap-baseline.py -t http://linkding-test:9090 -J zap.json -r zap.html -I || true
          docker cp zap:/zap/wrk/zap.json reports/zap.json
          docker cp zap:/zap/wrk/zap.html reports/zap.html
          docker rm -f zap
          docker volume rm -f zapwrk
        '''
      }
    }

    stage('Security Gate') {
      steps {
        script {
          def rc = sh(returnStatus: true, script: '''
            python3 devsecops/security/gate.py \
              --policy devsecops/security/policy.yml \
              --exceptions devsecops/security/exceptions.yml \
              --reports reports
          ''')
          if (rc == 10) {
            unstable('Security Gate: requer revisao / aceitacao de risco')
          } else if (rc != 0) {
            error("Security Gate: BLOQUEADO (codigo ${rc})")
          }
        }
      }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
      sh 'docker rm -f linkding-test zap 2>/dev/null || true; docker volume rm -f zapwrk 2>/dev/null || true'
    }
  }
}