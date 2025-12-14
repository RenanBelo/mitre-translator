# 🛡️ MITRE ATT&CK Viewer (PT-BR)

Ferramenta de consulta rápida para Analistas de SOC e Blue Team. Conecta-se à API oficial do MITRE ATT&CK e traduz as táticas e técnicas para Português (PT-BR) em tempo real, facilitando o estudo e a triagem de incidentes.

## 🚀 Funcionalidades

* **Consulta em Tempo Real:** Busca dados atualizados diretamente da base STIX do MITRE.
* **Tradução Automática:** Traduz descrições técnicas complexas e mitigações do Inglês para o Português usando a API do Google Translate.
* **Filtros Inteligentes:** Permite filtrar por Tática (fase do ataque, ex: *Initial Access*) ou busca livre por nome/ID.
* **Links Oficiais:** Redirecionamento direto para a documentação original.

## 🛠️ Tecnologias

* **Python**
* **Streamlit** (Interface Web)
* **Deep Translator** (Tradução)
* **Requests** (API Consumption)

## 📦 Como rodar localmente

1.  Clone o repositório.
2.  Instale as dependências:
    ```bash
    pip install -r requirements.txt
    ```
3.  Execute o app:
    ```bash
    streamlit run app.py
    ```
    *(Ou `python -m streamlit run app.py` se o comando acima falhar)*

## 📝 Autor

Desenvolvido para auxiliar na rotina e estudos de Cybersecurity (Blue Team).