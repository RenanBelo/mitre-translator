import streamlit as st
import requests
from deep_translator import GoogleTranslator

# ==============================
# CONFIGURAÇÃO DA PÁGINA
# ==============================
st.set_page_config(
    page_title="MITRE ATT&CK (PT-BR)",
    layout="wide",
    page_icon="🛡️"
)

# ==============================
# FUNÇÃO DE TRADUÇÃO
# ==============================
@st.cache_data(show_spinner=False)
def traduzir_texto(texto: str) -> str:
    if not texto:
        return ""
    try:
        translator = GoogleTranslator(source="auto", target="pt")
        limite = 4500
        partes = [texto[i:i+limite] for i in range(0, len(texto), limite)]
        return " ".join(translator.translate(p) for p in partes)
    except Exception:
        return texto

# ==============================
# FUNÇÃO: SUGERIR QUERY (NOVA IDEIA)
# ==============================
def sugerir_hunting(data_sources, mitre_id):
    """
    Gera templates de queries baseados nas fontes de dados do MITRE.
    Focado em KQL (Azure Sentinel/Defender) pois é muito usado em mercado enterprise.
    """
    dicas = []
    
    # Normaliza para minúsculas para facilitar a busca
    ds_str = " ".join(data_sources).lower()

    if "process creation" in ds_str or "command execution" in ds_str:
        dicas.append({
            "titulo": "Processos Suspeitos (KQL)",
            "query": f"""// Procurando execução de processos ligados à técnica {mitre_id}
DeviceProcessEvents
| where ProcessCommandLine has_any ("sc stop", "net stop", "taskkill") // Ajuste conforme a técnica
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated desc"""
        })
    
    if "service" in ds_str:
        dicas.append({
            "titulo": "Manipulação de Serviços (KQL)",
            "query": f"""// Eventos de Parada ou Modificação de Serviço (Event ID 7036, 7040, 7045)
SecurityEvent
| where EventID in (7036, 7040, 7045)
| where Message has "stopped" or Message has "disabled"
| project TimeGenerated, Computer, EventID, Message
| order by TimeGenerated desc"""
        })

    if "registry" in ds_str:
        dicas.append({
            "titulo": "Modificação de Registro (KQL)",
            "query": f"""// Monitoramento de chaves de registro suspeitas
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has "CurrentVersion\\\\Run" // Exemplo comum
| project TimeGenerated, DeviceName, RegistryKey, RegistryValueData, InitiatingProcessFileName"""
        })

    if "network" in ds_str:
        dicas.append({
            "titulo": "Tráfego de Rede (KQL)",
            "query": f"""// Conexões de rede suspeitas
DeviceNetworkEvents
| where RemotePort in (445, 3389, 22) // Portas comuns de adm
| project TimeGenerated, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName"""
        })

    if not dicas:
        dicas.append({
            "titulo": "Query Genérica (Busca Textual)",
            "query": f"""search "{mitre_id}"
| take 100"""
        })
        
    return dicas

# ==============================
# CARREGAMENTO DOS DADOS MITRE
# ==============================
MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

@st.cache_data(ttl=3600)
def carregar_dados_mitre():
    try:
        response = requests.get(MITRE_URL, timeout=60)
        response.raise_for_status()
    except Exception as e:
        st.error(f"Erro ao carregar MITRE: {e}")
        return None

    bundle = response.json()
    objects = bundle.get("objects", [])

    tecnicas = {}
    mitigacoes = {}
    atores = {}
    taticas = {}
    relacionamentos = []

    for obj in objects:
        tipo = obj.get("type")

        # -------- TÉCNICAS --------
        if tipo == "attack-pattern" and not obj.get("revoked", False):
            mitre_id = next(
                (r["external_id"] for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None
            )
            if not mitre_id: continue

            # 🔧 NORMALIZA DATA SOURCES
            raw_ds = obj.get("x_mitre_data_sources") or []
            data_sources = []
            for ds in raw_ds:
                if isinstance(ds, str): data_sources.append(ds)
                elif isinstance(ds, dict): 
                    data_sources.append(f"{ds.get('data_source_name')}: {ds.get('data_component_name')}")

            tecnicas[obj["id"]] = {
                "id": obj["id"],
                "mitre_id": mitre_id,
                "nome": obj.get("name"),
                "descricao": obj.get("description") or "",
                "deteccao": obj.get("x_mitre_detection") or "",
                "plataformas": obj.get("x_mitre_platforms") or [],
                "data_sources": data_sources,
                "fases": [f["phase_name"] for f in obj.get("kill_chain_phases", [])]
            }

        # -------- OUTROS OBJETOS --------
        elif tipo == "course-of-action":
            mitigacoes[obj["id"]] = {"nome": obj.get("name"), "descricao": obj.get("description") or ""}
        elif tipo == "x-mitre-tactic":
            taticas[obj["x_mitre_shortname"]] = obj.get("name")
        elif tipo in ["intrusion-set", "malware", "tool"]:
            atores[obj["id"]] = {"nome": obj.get("name"), "tipo": tipo}
        elif tipo == "relationship":
            relacionamentos.append(obj)

    mapa_mitigacao = {}
    mapa_procedimentos = {}

    for rel in relacionamentos:
        rtype = rel.get("relationship_type")
        src = rel.get("source_ref")
        tgt = rel.get("target_ref")
        desc = rel.get("description")

        if rtype == "mitigates" and tgt in tecnicas and src in mitigacoes:
            mapa_mitigacao.setdefault(tgt, []).append(mitigacoes[src])

        if rtype == "uses" and desc and tgt in tecnicas and src in atores:
            mapa_procedimentos.setdefault(tgt, []).append({
                "nome": atores[src]["nome"],
                "tipo": atores[src]["tipo"],
                "descricao": desc
            })

    return {"tecnicas": tecnicas, "mitigacoes": mapa_mitigacao, "procedimentos": mapa_procedimentos, "taticas": taticas}


# ==============================
# INTERFACE
# ==============================
st.title("🛡️ MITRE ATT&CK - Traduzido & Completo")
st.markdown("Ferramenta de apoio para análise de TTPs e Threat Hunting.")

dados = carregar_dados_mitre()

if dados:
    tecnicas = dados["tecnicas"]
    mapa_mitigacao = dados["mitigacoes"]
    mapa_procedimentos = dados["procedimentos"]
    taticas = dados["taticas"]

    # -------- SIDEBAR --------
    st.sidebar.header("🔍 Filtros")
    opcoes = ["Todas"] + list(taticas.values())
    tatica_escolhida = st.sidebar.selectbox("Fase do Ataque:", opcoes)

    slug_tatica = None
    if tatica_escolhida != "Todas":
        slug_tatica = next(k for k, v in taticas.items() if v == tatica_escolhida)

    busca = st.sidebar.text_input("Busca (Nome ou ID):").upper()

    # -------- FILTRAGEM --------
    lista = []
    for t in tecnicas.values():
        if slug_tatica and slug_tatica not in t["fases"]: continue
        if busca and busca not in t["mitre_id"] and busca not in t["nome"].upper(): continue
        lista.append(t)

    lista.sort(key=lambda x: x["mitre_id"])

    col_lista, col_detalhes = st.columns([1, 2])

    with col_lista:
        st.subheader(f"Técnicas ({len(lista)})")
        if lista:
            op_map = {f"{t['mitre_id']} - {t['nome']}": t["id"] for t in lista}
            escolha = st.radio("Lista", list(op_map.keys()), label_visibility="collapsed")
            tecnica_id = op_map[escolha]
        else:
            st.warning("Nenhuma técnica encontrada.")
            tecnica_id = None

    with col_detalhes:
        if tecnica_id:
            tec = tecnicas[tecnica_id]

            st.header(f"{tec['mitre_id']}: {tec['nome']}")
            if tec["plataformas"]:
                st.caption(f"💻 Plataformas: {', '.join(tec['plataformas'])}")

            # --- ABAS PARA ORGANIZAR (Mantendo a densidade, mas organizado) ---
            tab_desc, tab_mit, tab_hunt = st.tabs(["📖 Descrição", "🛡️ Mitigações", "🕵️ Laboratório de Hunting"])

            # TAB 1: DESCRIÇÃO
            with tab_desc:
                st.markdown("#### Resumo")
                st.markdown(traduzir_texto(tec["descricao"]))
                
                st.markdown("#### 🔥 Exemplos Reais (Procedures)")
                for p in mapa_procedimentos.get(tec["id"], [])[:5]:
                    st.markdown(f"**{p['nome']} ({p['tipo']})**: {traduzir_texto(p['descricao'])}")
                    st.divider()

            # TAB 2: MITIGAÇÕES (A Parede de Texto que você pediu)
            with tab_mit:
                mitigacoes_lista = mapa_mitigacao.get(tec["id"], [])
                if mitigacoes_lista:
                    for m in mitigacoes_lista:
                        st.markdown(f"### 🔹 {traduzir_texto(m['nome'])}")
                        st.markdown(traduzir_texto(m["descricao"])) # Texto completo visível
                        st.divider()
                else:
                    st.info("Nenhuma mitigação específica listada pelo MITRE.")

            # TAB 3: HUNTING (A NOVA IDEIA)
            with tab_hunt:
                st.markdown("#### 🧠 Inteligência de Detecção")
                st.info("Templates de busca baseados nos Data Sources desta técnica.")

                # Agrega Data Sources (Técnica + Subtécnicas se existirem)
                fontes = set(tec["data_sources"])
                
                # Gerar Dicas
                dicas = sugerir_hunting(fontes, tec["mitre_id"])
                
                if fontes:
                    st.write("**Fontes de Dados:** " + ", ".join(sorted(fontes)))
                
                for dica in dicas:
                    with st.expander(f"🔎 {dica['titulo']}", expanded=True):
                        st.code(dica['query'], language="kusto") # KQL syntax highlighting

                st.markdown("---")
                if tec["deteccao"]:
                    st.markdown("**Nota de Detecção Oficial (Traduzida):**")
                    st.write(traduzir_texto(tec["deteccao"]))

            st.markdown(f"[🔗 Link Oficial no MITRE](https://attack.mitre.org/techniques/{tec['mitre_id']})")