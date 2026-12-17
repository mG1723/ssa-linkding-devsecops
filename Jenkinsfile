pipeline {
  agent any
  options { timestamps(); timeout(time: 45, unit: 'MINUTES') }
  parameters { booleanParam(name: 'INJECT_FAULT', defaultValue: false) }
  stages {
    stage('Checkout') {
      steps {
        checkout scm
        sh 'rm -rf reports && mkdir reports'
      }
    }
    stage('SAST - Bandit') {
      steps {
        sh 'bandit -r bookmarks -x bookmarks/tests -f json -o reports/bandit.json || true'
      }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true }
  }
}