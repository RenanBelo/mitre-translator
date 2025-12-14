import streamlit as st
import requests
import pandas as pd
from deep_translator import GoogleTranslator

# Configuração da Página
st.set_page_config(page_title="MITRE ATT&CK (PT-BR)", layout="wide", page_icon="🛡️")


# --- FUNÇÃO DE TRADUÇÃO ---
@st.cache_data(show_spinner=False)
def traduzir_texto(texto):
    """
    Traduz do Inglês para Português usando Google Translate.
    Usa cache para não traduzir a mesma coisa duas vezes.
    """
    if not texto:
        return ""
    try:
        # O limite do Google é de aprox 5000 caracteres por vez.
        # Se for muito grande, cortamos (descrições do MITRE costumam ser ok)
        return GoogleTranslator(source='auto', target='pt').translate(texto[:4500])
    except Exception as e:
        return f"[Erro na tradução, exibindo original]: {texto}"


# --- CARREGAMENTO DE DADOS (Igual ao anterior) ---
MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


@st.cache_data
def carregar_dados_mitre():
    try:
        response = requests.get(MITRE_URL)
        if response.status_code != 200:
            st.error("Erro ao baixar dados do MITRE.")
            return None

        bundle = response.json()
        objects = bundle.get("objects", [])

        tecnicas = {}
        mitigacoes = {}
        relacionamentos = []
        taticas = {}

        for obj in objects:
            tipo_obj = obj.get("type")

            if tipo_obj == "attack-pattern":
                id_externo = next((ref["external_id"] for ref in obj.get("external_references", []) if
                                   ref["source_name"] == "mitre-attack"), None)
                if id_externo and not obj.get("revoked", False):
                    tecnicas[obj["id"]] = {
                        "id": obj["id"],
                        "mitre_id": id_externo,
                        "nome": obj.get("name"),
                        "descricao": obj.get("description", ""),
                        "fases_kill_chain": [fase["phase_name"] for fase in obj.get("kill_chain_phases", [])]
                    }

            elif tipo_obj == "course-of-action":
                mitigacoes[obj["id"]] = {
                    "nome": obj.get("name"),
                    "descricao": obj.get("description", "")
                }

            elif tipo_obj == "x-mitre-tactic":
                taticas[obj["x_mitre_shortname"]] = obj.get("name")

            elif tipo_obj == "relationship":
                relacionamentos.append(obj)

        mapa_tecnica_mitigacao = {}
        for rel in relacionamentos:
            if rel.get("relationship_type") == "mitigates":
                src = rel.get("source_ref")
                tgt = rel.get("target_ref")
                if tgt in tecnicas and src in mitigacoes:
                    if tgt not in mapa_tecnica_mitigacao:
                        mapa_tecnica_mitigacao[tgt] = []
                    mapa_tecnica_mitigacao[tgt].append(mitigacoes[src])

        return {"tecnicas": tecnicas, "mapa": mapa_tecnica_mitigacao, "taticas": taticas}

    except Exception as e:
        st.error(f"Erro crítico: {e}")
        return None


# --- INTERFACE ---

st.title("🛡️ MITRE ATT&CK - Traduzido")
st.markdown("Selecione uma técnica para ler a documentação traduzida em tempo real.")

dados = carregar_dados_mitre()

if dados:
    tecnicas = dados["tecnicas"]
    mapa_mitigacao = dados["mapa"]
    todas_taticas = dados["taticas"]

    # --- SIDEBAR ---
    st.sidebar.header("🔍 Filtros")
    opcoes_taticas = ["Todas"] + list(todas_taticas.values())
    nome_tatica = st.sidebar.selectbox("Fase do Ataque:", opcoes_taticas)

    slug_tatica = None
    if nome_tatica != "Todas":
        slug_tatica = next((k for k, v in todas_taticas.items() if v == nome_tatica), None)

    busca = st.sidebar.text_input("Busca (Nome ou ID):").upper()

    # --- FILTRAGEM ---
    lista_filtrada = []
    for t in tecnicas.values():
        match_tatica = True if not slug_tatica else (slug_tatica in t["fases_kill_chain"])
        match_busca = True if not busca else (busca in t["mitre_id"] or busca in t["nome"].upper())

        if match_tatica and match_busca:
            lista_filtrada.append(t)

    lista_filtrada.sort(key=lambda x: x["mitre_id"])

    # --- COLUNAS ---
    col_lista, col_detalhes = st.columns([1, 2])

    with col_lista:
        st.subheader(f"Técnicas ({len(lista_filtrada)})")
        if lista_filtrada:
            # Lista mostra o nome original (geralmente usamos o nome em inglês no mercado)
            opcoes = {f"{t['mitre_id']} - {t['nome']}": t['id'] for t in lista_filtrada}
            escolha = st.radio("Lista:", list(opcoes.keys()), label_visibility="collapsed")
            id_selecionado = opcoes[escolha]
        else:
            st.warning("Nada encontrado.")
            id_selecionado = None

    with col_detalhes:
        if id_selecionado:
            tec = tecnicas[id_selecionado]

            st.header(f"{tec['mitre_id']}: {tec['nome']}")
            st.caption("Traduzindo conteúdo, aguarde um instante...")

            # --- TRADUÇÃO EM TEMPO REAL ---
            with st.spinner('Traduzindo descrição...'):
                descricao_pt = traduzir_texto(tec["descricao"])

            with st.expander("📖 Descrição (Português)", expanded=True):
                st.markdown(descricao_pt)
                st.divider()
                st.caption("Original (Inglês):")
                st.text(tec["descricao"][:200] + "...")  # Mostra só um pedacinho do original

            st.subheader("🛡️ Mitigações (Defesa)")
            lista_mit = mapa_mitigacao.get(tec["id"], [])

            if lista_mit:
                for m in lista_mit:
                    # Traduz o nome e a descrição da mitigação
                    nome_mit_pt = traduzir_texto(m['nome'])
                    desc_mit_pt = traduzir_texto(m['descricao'])

                    st.success(f"**{nome_mit_pt}**")
                    st.write(desc_mit_pt)
            else:
                st.warning("Nenhuma mitigação específica listada.")

            st.markdown(f"[Link Oficial](https://attack.mitre.org/techniques/{tec['mitre_id']})")