import subprocess


def run(user_input):
    # DEMO: injeção de comandos propositada para testar o Security Gate
    subprocess.call("ls " + user_input, shell=True)