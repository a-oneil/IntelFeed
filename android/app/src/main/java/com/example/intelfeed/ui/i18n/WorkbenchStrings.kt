package com.example.intelfeed.ui.i18n

import androidx.compose.runtime.Composable

/** Translates an English Workbench phrase, replacing {0}, {1}… with [args]. A phrase with no row below
 * (a product name, a MITRE term, a value from the server) comes back unchanged. */
fun AppStrings.tr(english: String, vararg args: Any): String {
    val column = WORKBENCH_LANGUAGES.indexOf(language)
    val template = if (column <= 0) english else workbenchRows[english]?.get(column) ?: english
    // One pass, so text from the server that happens to contain "{1}" is left alone.
    return PLACEHOLDER.replace(template) { match ->
        args.getOrNull(match.groupValues[1].toInt())?.toString() ?: match.value
    }
}

@Composable
fun tr(english: String, vararg args: Any): String = LocalStrings.current.tr(english, *args)

private val PLACEHOLDER = Regex("\\{(\\d)\\}")

internal val WORKBENCH_LANGUAGES = listOf("en", "es", "fr", "de", "uk", "ru", "zh", "ja", "pt", "it")

// Columns follow WORKBENCH_LANGUAGES. Counts outside English read "Stories: 3", which needs no plural forms.
private const val TABS = """
Notes|Notas|Notes|Notizen|Нотатки|Заметки|笔记|メモ|Notas|Note
Note source|Origen de la nota|Source de la note|Notizquelle|Джерело нотатки|Источник заметки|笔记来源|メモの種類|Origem da nota|Origine della nota
All notes|Todas las notas|Toutes les notes|Alle Notizen|Усі нотатки|Все заметки|所有笔记|すべてのメモ|Todas as notas|Tutte le note
Pinned|Fijadas|Épinglées|Angeheftet|Закріплені|Закреплённые|已置顶|ピン留め|Fixadas|Fissate
Article notes|Notas de artículos|Notes d’articles|Artikelnotizen|Нотатки до статей|Заметки к статьям|文章笔记|記事のメモ|Notas de artigos|Note sugli articoli
Entity notes|Notas de entidades|Notes d’entités|Entitätsnotizen|Нотатки до сутностей|Заметки к сущностям|实体笔记|エンティティのメモ|Notas de entidades|Note sulle entità
Telemetry source notes|Notas de fuentes de telemetría|Notes sur les sources de télémétrie|Notizen zu Telemetriequellen|Нотатки до джерел телеметрії|Заметки об источниках телеметрии|遥测来源笔记|テレメトリソースのメモ|Notas de fontes de telemetria|Note sulle fonti di telemetria
Nothing tracked|Nada en seguimiento|Rien de suivi|Nichts verfolgt|Нічого не відстежується|Ничего не отслеживается|没有跟踪中的威胁|追跡中の脅威はありません|Nada acompanhado|Niente in monitoraggio
Track a threat to keep it here until you mark it handled.|Sigue una amenaza para mantenerla aquí hasta que la marques como gestionada.|Suivez une menace pour la garder ici jusqu’à ce que vous la marquiez comme traitée.|Verfolgen Sie eine Bedrohung, damit sie hier bleibt, bis Sie sie als bearbeitet markieren.|Відстежуйте загрозу, щоб вона була тут, доки ви не позначите її опрацьованою.|Отслеживайте угрозу, чтобы она оставалась здесь, пока вы не отметите её обработанной.|跟踪某个威胁，它会一直留在这里，直到你将其标记为已处理。|脅威を追跡すると、対応済みにするまでここに表示されます。|Acompanhe uma ameaça para mantê-la aqui até marcá-la como tratada.|Monitora una minaccia per tenerla qui finché non la segni come gestita.
Nothing handled or dismissed|Nada gestionado ni descartado|Rien de traité ni d’ignoré|Nichts bearbeitet oder verworfen|Немає опрацьованих або відхилених|Нет обработанных или отклонённых|没有已处理或已忽略的威胁|対応済み・却下済みの脅威はありません|Nada tratado ou dispensado|Niente gestito o ignorato
Threats you mark handled or dismiss in this time window are listed here.|Aquí aparecen las amenazas que marques como gestionadas o descartes en este periodo.|Les menaces que vous marquez comme traitées ou ignorez dans cette période apparaissent ici.|Bedrohungen, die Sie in diesem Zeitraum als bearbeitet markieren oder verwerfen, erscheinen hier.|Тут показано загрози, які ви позначили опрацьованими або відхилили за цей період.|Здесь показаны угрозы, которые вы отметили обработанными или отклонили за этот период.|你在此时间范围内标记为已处理或已忽略的威胁会列在这里。|この期間に対応済みにした、または却下した脅威がここに表示されます。|As ameaças que você marcar como tratadas ou dispensar neste período aparecem aqui.|Le minacce che segni come gestite o ignori in questo periodo sono elencate qui.
No open threats|No hay amenazas abiertas|Aucune menace ouverte|Keine offenen Bedrohungen|Немає відкритих загроз|Нет открытых угроз|没有未处理的威胁|未対応の脅威はありません|Nenhuma ameaça aberta|Nessuna minaccia aperta
Nothing in this time window reaches the board. Try a longer window or fewer sources in the filters.|Nada en este periodo llega al panel. Prueba un periodo más largo o menos fuentes en los filtros.|Rien dans cette période n’atteint le tableau. Essayez une période plus longue ou moins de sources dans les filtres.|In diesem Zeitraum erreicht nichts die Übersicht. Versuchen Sie einen längeren Zeitraum oder weniger Quellen in den Filtern.|За цей період нічого не потрапило на дошку. Спробуйте довший період або менше джерел у фільтрах.|За этот период ничего не попало на доску. Попробуйте более длинный период или меньше источников в фильтрах.|此时间范围内没有内容达到看板标准。请尝试更长的时间范围，或在筛选中减少来源数。|この期間にボードに載るものはありません。期間を長くするか、フィルターで情報源の数を減らしてください。|Nada neste período chega ao painel. Tente um período maior ou menos fontes nos filtros.|Niente in questo periodo arriva al quadro. Prova un periodo più lungo o meno fonti nei filtri.
Dismissed|Descartada|Ignorée|Verworfen|Відхилена|Отклонена|已忽略|却下済み|Dispensada|Ignorata
article|artículo|article|Artikel|стаття|статья|篇文章|件の記事|artigo|articolo
articles|artículos|articles|Artikel|статті|статьи|篇文章|件の記事|artigos|articoli
Back to Workbench|Volver a Workbench|Retour à l’atelier|Zurück zur Workbench|Назад до аналітики|Назад к аналитике|返回工作台|ワークベンチに戻る|Voltar ao Workbench|Torna al Workbench
CVEs|CVE|CVE|CVEs|CVE|CVE|CVE|CVE|CVEs|CVE
TTPs|TTP|TTP|TTPs|TTP|TTP|TTP|TTP|TTPs|TTP
DETECTION|DETECCIÓN|DÉTECTION|ERKENNUNG|ВИЯВЛЕННЯ|ОБНАРУЖЕНИЕ|检测|検知|DETECÇÃO|RILEVAMENTO
ENTITIES|ENTIDADES|ENTITÉS|ENTITÄTEN|СУТНОСТІ|СУЩНОСТИ|实体|エンティティ|ENTIDADES|ENTITÀ
INTELLIGENCE|INTELIGENCIA|RENSEIGNEMENT|INTELLIGENCE|РОЗВІДКА|РАЗВЕДКА|情报|インテリジェンス|INTELIGÊNCIA|INTELLIGENCE
REVIEW · ADMIN|REVISIÓN · ADMIN|RÉVISION · ADMIN|PRÜFUNG · ADMIN|ПЕРЕВІРКА · АДМІН|ПРОВЕРКА · АДМИН|审核 · 管理员|レビュー · 管理者|REVISÃO · ADMIN|REVISIONE · ADMIN
Find a section or entity|Buscar una sección o entidad|Trouver une section ou une entité|Bereich oder Entität finden|Знайти розділ або сутність|Найти раздел или сущность|查找版块或实体|セクションやエンティティを探す|Encontrar uma seção ou entidade|Trova una sezione o un’entità
More filters|Más filtros|Plus de filtres|Weitere Filter|Більше фільтрів|Больше фильтров|更多筛选|その他のフィルター|Mais filtros|Altri filtri
Name or alias|Nombre o alias|Nom ou alias|Name oder Alias|Назва або псевдонім|Название или псевдоним|名称或别名|名前または別名|Nome ou alias|Nome o alias
Queue|Cola|File|Warteschlange|Черга|Очередь|队列|キュー|Fila|Coda
Rules library|Biblioteca de reglas|Bibliothèque de règles|Regelbibliothek|Бібліотека правил|Библиотека правил|规则库|ルールライブラリ|Biblioteca de regras|Libreria di regole
Search everything for “{0}”|Buscar «{0}» en todo|Tout rechercher pour « {0} »|Überall nach „{0}“ suchen|Шукати «{0}» усюди|Искать «{0}» везде|全站搜索“{0}”|「{0}」をすべて検索|Pesquisar “{0}” em tudo|Cerca “{0}” ovunque
Telemetry|Telemetría|Télémétrie|Telemetrie|Телеметрія|Телеметрия|遥测|テレメトリ|Telemetria|Telemetria
ATT&CK matrix|Matriz ATT&CK|Matrice ATT&CK|ATT&CK-Matrix|Матриця ATT&CK|Матрица ATT&CK|ATT&CK 矩阵|ATT&CK マトリクス|Matriz ATT&CK|Matrice ATT&CK
Ransomware|Ransomware|Rançongiciels|Ransomware|Програми-вимагачі|Программы-вымогатели|勒索软件|ランサムウェア|Ransomware|Ransomware
Weaknesses|Debilidades|Faiblesses|Schwachstellentypen|Типи слабкостей|Типы слабостей|弱点|脆弱性タイプ|Fraquezas|Debolezze
Observables|Observables|Observables|Observables|Спостережувані дані|Наблюдаемые данные|可观测对象|観測データ|Observáveis|Osservabili
Tools|Herramientas|Outils|Werkzeuge|Інструменти|Инструменты|工具|ツール|Ferramentas|Strumenti
Vendors|Proveedores|Éditeurs|Hersteller|Постачальники|Поставщики|供应商|ベンダー|Fornecedores|Fornitori
Products|Productos|Produits|Produkte|Продукти|Продукты|产品|製品|Produtos|Prodotti
Countries|Países|Pays|Länder|Країни|Страны|国家/地区|国|Países|Paesi
Detection rules|Reglas de detección|Règles de détection|Erkennungsregeln|Правила виявлення|Правила обнаружения|检测规则|検知ルール|Regras de detecção|Regole di rilevamento
Campaigns|Campañas|Campagnes|Kampagnen|Кампанії|Кампании|攻击活动|キャンペーン|Campanhas|Campagne
Mitigations|Mitigaciones|Mesures d’atténuation|Gegenmaßnahmen|Заходи протидії|Меры защиты|缓解措施|緩和策|Mitigações|Mitigazioni
Watchlist|Lista de seguimiento|Liste de suivi|Beobachtungsliste|Список стеження|Список наблюдения|关注列表|ウォッチリスト|Lista de observação|Lista di osservazione
Threats|Amenazas|Menaces|Bedrohungen|Загрози|Угрозы|威胁|脅威|Ameaças|Minacce
Reports|Informes|Rapports|Berichte|Звіти|Отчёты|报告|レポート|Relatórios|Report
Telemetry notes|Notas de telemetría|Notes de télémétrie|Telemetrie-Notizen|Нотатки телеметрії|Заметки телеметрии|遥测笔记|テレメトリメモ|Notas de telemetria|Note di telemetria
Review queue|Cola de revisión|File de révision|Prüfwarteschlange|Черга перевірки|Очередь проверки|审核队列|レビュー待ち|Fila de revisão|Coda di revisione
Entities to review|Entidades por revisar|Entités à vérifier|Zu prüfende Entitäten|Сутності на перевірку|Сущности на проверку|待审核实体|レビュー対象エンティティ|Entidades a revisar|Entità da rivedere
Unreviewed relationships|Relaciones sin revisar|Relations non vérifiées|Ungeprüfte Beziehungen|Неперевірені зв’язки|Непроверенные связи|未审核的关系|未レビューの関係|Relações não revisadas|Relazioni non riviste
Review history|Historial de revisión|Historique des révisions|Prüfverlauf|Історія перевірок|История проверок|审核历史|レビュー履歴|Histórico de revisões|Cronologia revisioni
Requirements|Requisitos|Exigences|Anforderungen|Вимоги|Требования|情报需求|要件|Requisitos|Requisiti
No matching tabs|No hay pestañas coincidentes|Aucun onglet correspondant|Keine passenden Tabs|Немає відповідних вкладок|Нет подходящих вкладок|没有匹配的标签页|一致するタブはありません|Nenhuma aba correspondente|Nessuna scheda corrispondente
Search {0}|Buscar: {0}|Rechercher : {0}|Suchen: {0}|Пошук: {0}|Поиск: {0}|搜索{0}|{0}を検索|Pesquisar: {0}|Cerca: {0}
Clear search|Borrar búsqueda|Effacer la recherche|Suche löschen|Очистити пошук|Очистить поиск|清除搜索|検索をクリア|Limpar pesquisa|Cancella ricerca
No results|Sin resultados|Aucun résultat|Keine Ergebnisse|Немає результатів|Нет результатов|没有结果|結果なし|Nenhum resultado|Nessun risultato
No items match your search and filters.|Ningún elemento coincide con la búsqueda y los filtros.|Aucun élément ne correspond à la recherche et aux filtres.|Nichts entspricht deiner Suche und deinen Filtern.|Нічого не відповідає пошуку та фільтрам.|Ничего не соответствует поиску и фильтрам.|没有符合搜索和筛选条件的项目。|検索とフィルターに一致する項目はありません。|Nenhum item corresponde à pesquisa e aos filtros.|Nessun elemento corrisponde alla ricerca e ai filtri.
There’s nothing in this section yet.|Aún no hay nada en esta sección.|Il n’y a encore rien dans cette section.|In diesem Bereich gibt es noch nichts.|У цьому розділі поки нічого немає.|В этом разделе пока ничего нет.|此部分还没有内容。|このセクションにはまだ何もありません。|Ainda não há nada nesta seção.|Non c’è ancora nulla in questa sezione.
Clear search and filters|Borrar búsqueda y filtros|Effacer la recherche et les filtres|Suche und Filter löschen|Очистити пошук і фільтри|Очистить поиск и фильтры|清除搜索和筛选|検索とフィルターをクリア|Limpar pesquisa e filtros|Cancella ricerca e filtri
Filters|Filtros|Filtres|Filter|Фільтри|Фильтры|筛选|フィルター|Filtros|Filtri
{0} filters|Filtros: {0}|Filtres : {0}|Filter: {0}|Фільтри: {0}|Фильтры: {0}|{0}筛选|{0}のフィルター|Filtros: {0}|Filtri: {0}
Remove {0} filter|Quitar filtro: {0}|Retirer le filtre : {0}|Filter entfernen: {0}|Вилучити фільтр: {0}|Убрать фильтр: {0}|移除筛选：{0}|フィルターを削除：{0}|Remover filtro: {0}|Rimuovi filtro: {0}
Retry loading filter options|Volver a cargar opciones de filtro|Recharger les options de filtre|Filteroptionen erneut laden|Завантажити параметри фільтрів ще раз|Загрузить параметры фильтров ещё раз|重新加载筛选选项|フィルターの選択肢を再読み込み|Recarregar opções de filtro|Ricarica opzioni dei filtri
Text, comparison, * for present, ! for missing|Texto, comparación, * si existe, ! si falta|Texte, comparaison, * si présent, ! si absent|Text, Vergleich, * für vorhanden, ! für fehlend|Текст, порівняння, * є, ! немає|Текст, сравнение, * есть, ! нет|文本、比较，* 表示有值，! 表示无值|テキスト、比較、* は値あり、! は値なし|Texto, comparação, * se presente, ! se ausente|Testo, confronto, * se presente, ! se mancante
Reset filters|Restablecer filtros|Réinitialiser les filtres|Filter zurücksetzen|Скинути фільтри|Сбросить фильтры|重置筛选|フィルターをリセット|Redefinir filtros|Reimposta filtri
Apply filters|Aplicar filtros|Appliquer les filtres|Filter anwenden|Застосувати фільтри|Применить фильтры|应用筛选|フィルターを適用|Aplicar filtros|Applica filtri
"""

private const val RECORDS = """
Change state for {0}|Cambiar estado de {0}|Changer l’état de {0}|Status ändern: {0}|Змінити стан: {0}|Изменить состояние: {0}|更改 {0} 的状态|{0} の状態を変更|Alterar estado de {0}|Cambia stato di {0}
Track|Seguir|Suivre|Verfolgen|Відстежувати|Отслеживать|跟踪|追跡|Acompanhar|Segui
Mark handled|Marcar como gestionada|Marquer comme traitée|Als bearbeitet markieren|Позначити опрацьованою|Отметить обработанной|标记为已处理|対応済みにする|Marcar como tratada|Segna come gestita
Dismiss|Descartar|Ignorer|Verwerfen|Відхилити|Отклонить|忽略|却下|Dispensar|Ignora
Reopen|Reabrir|Rouvrir|Wieder öffnen|Відкрити знову|Открыть снова|重新打开|再開|Reabrir|Riapri
Open|Abierta|Ouverte|Offen|Відкрита|Открыта|待处理|未対応|Aberta|Aperta
Tracked|En seguimiento|Suivie|Verfolgt|Відстежується|Отслеживается|跟踪中|追跡中|Acompanhada|Seguita
Handled|Gestionada|Traitée|Bearbeitet|Опрацьована|Обработана|已处理|対応済み|Tratada|Gestita
Muted|Silenciado|En sourdine|Stummgeschaltet|Приглушено|Заглушено|已静音|ミュート中|Silenciado|Silenziato
Story|Historia|Dossier|Story|Сюжет|Сюжет|事件|ストーリー|História|Storia
In your stack|En tu infraestructura|Dans votre environnement|In deiner Umgebung|У вашому середовищі|В вашей среде|在你的技术栈中|自社環境で使用中|No seu ambiente|Nel tuo ambiente
{0} story|Historias: {0}|Dossiers : {0}|Storys: {0}|Сюжети: {0}|Сюжеты: {0}|事件：{0}|ストーリー：{0}|Histórias: {0}|Storie: {0}
{0} stories|Historias: {0}|Dossiers : {0}|Storys: {0}|Сюжети: {0}|Сюжеты: {0}|事件：{0}|ストーリー：{0}|Histórias: {0}|Storie: {0}
{0} source|Fuentes: {0}|Sources : {0}|Quellen: {0}|Джерела: {0}|Источники: {0}|来源：{0}|情報源：{0}|Fontes: {0}|Fonti: {0}
{0} sources|Fuentes: {0}|Sources : {0}|Quellen: {0}|Джерела: {0}|Источники: {0}|来源：{0}|情報源：{0}|Fontes: {0}|Fonti: {0}
Profile|Perfil|Profil|Profil|Профіль|Профиль|资料|プロフィール|Perfil|Profilo
Lead article|Artículo principal|Article principal|Leitartikel|Головна стаття|Главная статья|主要文章|主要記事|Artigo principal|Articolo principale
Hunt pack|Paquete de caza|Kit de chasse|Hunt-Paket|Пакет полювання|Пакет для охоты|狩猎包|ハントパック|Pacote de caça|Pacchetto di hunting
Open web editor|Abrir editor web|Ouvrir l’éditeur web|Web-Editor öffnen|Відкрити вебредактор|Открыть веб-редактор|打开网页编辑器|Web エディターを開く|Abrir editor web|Apri editor web
Share public link|Compartir enlace público|Partager un lien public|Öffentlichen Link teilen|Поділитися публічним посиланням|Поделиться публичной ссылкой|分享公开链接|公開リンクを共有|Compartilhar link público|Condividi link pubblico
Revoke public link|Revocar enlace público|Révoquer le lien public|Öffentlichen Link widerrufen|Відкликати публічне посилання|Отозвать публичную ссылку|撤销公开链接|公開リンクを取り消す|Revogar link público|Revoca link pubblico
Revoke public link?|¿Revocar el enlace público?|Révoquer le lien public ?|Öffentlichen Link widerrufen?|Відкликати публічне посилання?|Отозвать публичную ссылку?|撤销公开链接？|公開リンクを取り消しますか？|Revogar o link público?|Revocare il link pubblico?
All public links to this report will stop working.|Todos los enlaces públicos a este informe dejarán de funcionar.|Tous les liens publics vers ce rapport cesseront de fonctionner.|Alle öffentlichen Links zu diesem Bericht funktionieren dann nicht mehr.|Усі публічні посилання на цей звіт перестануть працювати.|Все публичные ссылки на этот отчёт перестанут работать.|此报告的所有公开链接都将失效。|このレポートの公開リンクはすべて使えなくなります。|Todos os links públicos deste relatório deixarão de funcionar.|Tutti i link pubblici a questo report smetteranno di funzionare.
People who have your link will lose access through it.|Quienes tengan tu enlace perderán el acceso por él.|Les personnes ayant votre lien n’y auront plus accès.|Personen mit deinem Link verlieren darüber den Zugriff.|Люди з вашим посиланням втратять доступ через нього.|Люди с вашей ссылкой потеряют доступ по ней.|持有你的链接的人将无法再通过它访问。|あなたのリンクを持つ人は、そこからアクセスできなくなります。|Quem tiver seu link perderá o acesso por ele.|Chi ha il tuo link non potrà più usarlo per accedere.
This report has no active public links.|Este informe no tiene enlaces públicos activos.|Ce rapport n’a aucun lien public actif.|Dieser Bericht hat keine aktiven öffentlichen Links.|Цей звіт не має активних публічних посилань.|У этого отчёта нет активных публичных ссылок.|此报告没有有效的公开链接。|このレポートに有効な公開リンクはありません。|Este relatório não tem links públicos ativos.|Questo report non ha link pubblici attivi.
Revoke|Revocar|Révoquer|Widerrufen|Відкликати|Отозвать|撤销|取り消す|Revogar|Revoca
Cancel|Cancelar|Annuler|Abbrechen|Скасувати|Отмена|取消|キャンセル|Cancelar|Annulla
Open source link|Abrir enlace de la fuente|Ouvrir le lien source|Quelllink öffnen|Відкрити посилання на джерело|Открыть ссылку на источник|打开来源链接|ソースのリンクを開く|Abrir link da fonte|Apri link della fonte
{0} confidence|Confianza: {0}|Confiance : {0}|Konfidenz: {0}|Достовірність: {0}|Достоверность: {0}|置信度：{0}|確度：{0}|Confiança: {0}|Affidabilità: {0}
Applied by {0}|Aplicado por: {0}|Appliqué par : {0}|Angewendet von: {0}|Застосовано: {0}|Применено: {0}|应用者：{0}|適用者：{0}|Aplicado por: {0}|Applicato da: {0}
Possible duplicate of {0}|Posible duplicado de {0}|Doublon possible de {0}|Mögliches Duplikat von {0}|Можливий дублікат: {0}|Возможный дубликат: {0}|可能与 {0} 重复|{0} と重複の可能性|Possível duplicata de {0}|Possibile duplicato di {0}
Open profile|Abrir perfil|Ouvrir le profil|Profil öffnen|Відкрити профіль|Открыть профиль|打开资料|プロフィールを開く|Abrir perfil|Apri profilo
Read source article|Leer artículo fuente|Lire l’article source|Quellartikel lesen|Читати статтю-джерело|Читать исходную статью|阅读来源文章|元記事を読む|Ler artigo de origem|Leggi articolo di origine
Evidence and reviews|Pruebas y revisiones|Preuves et révisions|Belege und Prüfungen|Докази та перевірки|Доказательства и проверки|证据与审核|根拠とレビュー|Evidências e revisões|Prove e revisioni
Relationship evidence|Pruebas de la relación|Preuves de la relation|Belege der Beziehung|Докази зв’язку|Доказательства связи|关系证据|関係の根拠|Evidências da relação|Prove della relazione
Showing {0} of {1} articles|Mostrando {0} de {1} artículos|{0} articles affichés sur {1}|{0} von {1} Artikeln|Показано статей: {0} з {1}|Показано статей: {0} из {1}|显示 {0}/{1} 篇文章|{1} 件中 {0} 件の記事を表示|Mostrando {0} de {1} artigos|{0} articoli su {1}
{0} article|Artículos: {0}|Articles : {0}|Artikel: {0}|Статті: {0}|Статьи: {0}|文章：{0}|記事：{0}|Artigos: {0}|Articoli: {0}
{0} articles|Artículos: {0}|Articles : {0}|Artikel: {0}|Статті: {0}|Статьи: {0}|文章：{0}|記事：{0}|Artigos: {0}|Articoli: {0}
Source entity · {0}|Entidad de origen · {0}|Entité source · {0}|Quellentität · {0}|Сутність-джерело · {0}|Исходная сущность · {0}|源实体 · {0}|関係元 · {0}|Entidade de origem · {0}|Entità di origine · {0}
Target entity · {0}|Entidad de destino · {0}|Entité cible · {0}|Zielentität · {0}|Цільова сутність · {0}|Целевая сущность · {0}|目标实体 · {0}|関係先 · {0}|Entidade de destino · {0}|Entità di destinazione · {0}
Read article|Leer artículo|Lire l’article|Artikel lesen|Читати статтю|Читать статью|阅读文章|記事を読む|Ler artigo|Leggi articolo
No reviews yet|Aún no hay revisiones|Aucune révision pour l’instant|Noch keine Prüfungen|Перевірок ще немає|Проверок пока нет|尚无审核|レビューはまだありません|Ainda não há revisões|Ancora nessuna revisione
Reviews ({0})|Revisiones ({0})|Révisions ({0})|Prüfungen ({0})|Перевірки ({0})|Проверки ({0})|审核 ({0})|レビュー ({0})|Revisões ({0})|Revisioni ({0})
Excluded from the verdict|Excluida del veredicto|Exclue du verdict|Vom Urteil ausgenommen|Не враховано у вердикті|Не учтено в вердикте|未计入结论|判定から除外|Excluída do veredito|Esclusa dal verdetto
History|Historial|Historique|Verlauf|Історія|История|历史|履歴|Histórico|Cronologia
No history recorded for this rule.|Esta regla no tiene historial.|Aucun historique pour cette règle.|Kein Verlauf für diese Regel vorhanden.|Для цього правила немає історії.|Для этого правила нет истории.|此规则没有历史记录。|このルールの履歴はありません。|Não há histórico para esta regra.|Nessuna cronologia per questa regola.
Saved versions|Versiones guardadas|Versions enregistrées|Gespeicherte Versionen|Збережені версії|Сохранённые версии|已保存的版本|保存済みバージョン|Versões salvas|Versioni salvate
Version {0} · {1}|Versión {0} · {1}|Version {0} · {1}|Version {0} · {1}|Версія {0} · {1}|Версия {0} · {1}|版本 {0} · {1}|バージョン {0} · {1}|Versão {0} · {1}|Versione {0} · {1}
Hide rule|Ocultar regla|Masquer la règle|Regel ausblenden|Сховати правило|Скрыть правило|隐藏规则|ルールを隠す|Ocultar regra|Nascondi regola
View saved rule|Ver regla guardada|Voir la règle enregistrée|Gespeicherte Regel ansehen|Переглянути збережене правило|Посмотреть сохранённое правило|查看已保存的规则|保存済みルールを表示|Ver regra salva|Vedi regola salvata
Upstream history|Historial de origen|Historique en amont|Upstream-Verlauf|Історія у джерелі|История в источнике|上游历史|上流の履歴|Histórico de origem|Cronologia upstream
View commit|Ver commit|Voir le commit|Commit ansehen|Переглянути коміт|Посмотреть коммит|查看提交|コミットを表示|Ver commit|Vedi commit
All time|Todo el tiempo|Toute la période|Gesamter Zeitraum|Увесь час|Всё время|全部时间|全期間|Todo o período|Tutto il periodo
{0} days|{0} días|{0} jours|{0} Tage|Днів: {0}|Дней: {0}|{0} 天|{0} 日間|{0} dias|{0} giorni
Could not open the selected file.|No se pudo abrir el archivo elegido.|Impossible d’ouvrir le fichier choisi.|Die gewählte Datei konnte nicht geöffnet werden.|Не вдалося відкрити вибраний файл.|Не удалось открыть выбранный файл.|无法打开所选文件。|選択したファイルを開けませんでした。|Não foi possível abrir o arquivo escolhido.|Impossibile aprire il file scelto.
Hunt package saved.|Paquete de caza guardado.|Kit de chasse enregistré.|Hunt-Paket gespeichert.|Пакет полювання збережено.|Пакет для охоты сохранён.|狩猎包已保存。|ハントパックを保存しました。|Pacote de caça salvo.|Pacchetto di hunting salvato.
Saving package…|Guardando paquete…|Enregistrement du kit…|Paket wird gespeichert…|Збереження пакета…|Сохранение пакета…|正在保存…|パックを保存中…|Salvando pacote…|Salvataggio del pacchetto…
Save hunt package (.zip)|Guardar paquete de caza (.zip)|Enregistrer le kit de chasse (.zip)|Hunt-Paket speichern (.zip)|Зберегти пакет полювання (.zip)|Сохранить пакет для охоты (.zip)|保存狩猎包 (.zip)|ハントパックを保存 (.zip)|Salvar pacote de caça (.zip)|Salva pacchetto di hunting (.zip)
Drafting hunt hypotheses…|Redactando hipótesis de caza…|Rédaction des hypothèses de chasse…|Hunt-Hypothesen werden erstellt…|Створення гіпотез полювання…|Составление гипотез для охоты…|正在起草狩猎假设…|ハント仮説を作成中…|Elaborando hipóteses de caça…|Creazione delle ipotesi di hunting…
The last draft failed.|El último borrador falló.|Le dernier brouillon a échoué.|Der letzte Entwurf ist fehlgeschlagen.|Останню чернетку не вдалося створити.|Последний черновик не удалось создать.|上次起草失败。|前回の作成に失敗しました。|O último rascunho falhou.|L’ultima bozza non è riuscita.
No hunt pack for this scope yet.|Aún no hay paquete de caza para este alcance.|Aucun kit de chasse pour cette période.|Noch kein Hunt-Paket für diesen Zeitraum.|Пакета полювання для цього періоду ще немає.|Пакета для охоты за этот период пока нет.|此范围尚无狩猎包。|この範囲のハントパックはまだありません。|Ainda não há pacote de caça para este escopo.|Ancora nessun pacchetto di hunting per questo ambito.
Draft hunt pack|Redactar paquete de caza|Rédiger un kit de chasse|Hunt-Paket erstellen|Створити пакет полювання|Составить пакет для охоты|起草狩猎包|ハントパックを作成|Elaborar pacote de caça|Crea pacchetto di hunting
Draft more hypotheses|Redactar más hipótesis|Rédiger d’autres hypothèses|Weitere Hypothesen erstellen|Створити більше гіпотез|Составить ещё гипотезы|起草更多假设|仮説を追加作成|Elaborar mais hipóteses|Crea altre ipotesi
Log source · {0}|Fuente de registros · {0}|Source de journaux · {0}|Logquelle · {0}|Джерело журналів · {0}|Источник журналов · {0}|日志来源 · {0}|ログソース · {0}|Fonte de logs · {0}|Fonte dei log · {0}
Required telemetry available|Telemetría necesaria disponible|Télémétrie requise disponible|Benötigte Telemetrie vorhanden|Потрібна телеметрія доступна|Нужная телеметрия доступна|所需遥测可用|必要なテレメトリあり|Telemetria necessária disponível|Telemetria richiesta disponibile
Missing required telemetry|Falta telemetría necesaria|Télémétrie requise manquante|Benötigte Telemetrie fehlt|Бракує потрібної телеметрії|Не хватает нужной телеметрии|缺少所需遥测|必要なテレメトリが不足|Falta telemetria necessária|Telemetria richiesta mancante
Collected|Recopilada|Collectée|Erfasst|Збирається|Собирается|已采集|収集済み|Coletada|Raccolta
Missing|Falta|Manquante|Fehlt|Відсутня|Отсутствует|缺失|なし|Ausente|Mancante
False positives · {0}|Falsos positivos · {0}|Faux positifs · {0}|Fehlalarme · {0}|Хибні спрацювання · {0}|Ложные срабатывания · {0}|误报 · {0}|誤検知 · {0}|Falsos positivos · {0}|Falsi positivi · {0}
"""

private const val FILTERS = """
Any|Cualquiera|Tous|Alle|Будь-який|Любой|不限|指定なし|Qualquer|Qualsiasi
Sort by|Ordenar por|Trier par|Sortieren nach|Сортувати за|Сортировать по|排序方式|並べ替え|Ordenar por|Ordina per
Server default|Predeterminado del servidor|Par défaut du serveur|Serverstandard|Типово для сервера|По умолчанию сервера|服务器默认|サーバーの既定|Padrão do servidor|Predefinito del server
Name A–Z|Nombre A–Z|Nom A–Z|Name A–Z|Назва А–Я|Название А–Я|名称 A–Z|名前順 A–Z|Nome A–Z|Nome A–Z
Title A–Z|Título A–Z|Titre A–Z|Titel A–Z|Заголовок А–Я|Заголовок А–Я|标题 A–Z|タイトル順 A–Z|Título A–Z|Titolo A–Z
Most articles|Más artículos|Plus d’articles|Meiste Artikel|Найбільше статей|Больше всего статей|文章最多|記事の多い順|Mais artigos|Più articoli
Last seen|Visto por última vez|Vu récemment|Zuletzt gesehen|Нещодавно помічені|Недавно замеченные|最近出现|最終確認順|Visto por último|Visti di recente
Newest|Más recientes|Plus récents|Neueste|Найновіші|Самые новые|最新|新しい順|Mais recentes|Più recenti
Recently updated|Actualizados recientemente|Mis à jour récemment|Kürzlich aktualisiert|Нещодавно оновлені|Недавно обновлённые|最近更新|更新順|Atualizados recentemente|Aggiornati di recente
Upstream updated|Actualizados en origen|Mis à jour en amont|Upstream aktualisiert|Оновлені у джерелі|Обновлённые в источнике|上游更新|上流の更新順|Atualizados na origem|Aggiornati upstream
Highest risk|Mayor riesgo|Risque le plus élevé|Höchstes Risiko|Найвищий ризик|Самый высокий риск|风险最高|リスクの高い順|Maior risco|Rischio più alto
Highest CVSS|CVSS más alto|CVSS le plus élevé|Höchster CVSS|Найвищий CVSS|Самый высокий CVSS|CVSS 最高|CVSS の高い順|Maior CVSS|CVSS più alto
Highest EPSS|EPSS más alto|EPSS le plus élevé|Höchster EPSS|Найвищий EPSS|Самый высокий EPSS|EPSS 最高|EPSS の高い順|Maior EPSS|EPSS più alto
Highest confidence|Mayor confianza|Confiance la plus élevée|Höchste Konfidenz|Найвища достовірність|Самая высокая достоверность|置信度最高|確度の高い順|Maior confiança|Affidabilità più alta
Most sources|Más fuentes|Plus de sources|Meiste Quellen|Найбільше джерел|Больше всего источников|来源最多|情報源の多い順|Mais fontes|Più fonti
Most CVEs|Más CVE|Plus de CVE|Meiste CVEs|Найбільше CVE|Больше всего CVE|CVE 最多|CVE の多い順|Mais CVEs|Più CVE
Most known exploited CVEs|Más CVE explotados conocidos|Plus de CVE exploitées connues|Meiste bekannt ausgenutzte CVEs|Найбільше відомих експлуатованих CVE|Больше всего известных эксплуатируемых CVE|已知被利用 CVE 最多|悪用確認済み CVE の多い順|Mais CVEs explorados conhecidos|Più CVE sfruttate note
Show|Mostrar|Afficher|Anzeigen|Показати|Показать|显示|表示|Mostrar|Mostra
Threats and stories|Amenazas e historias|Menaces et dossiers|Bedrohungen und Storys|Загрози та сюжети|Угрозы и сюжеты|威胁和事件|脅威とストーリー|Ameaças e histórias|Minacce e storie
Vulnerabilities|Vulnerabilidades|Vulnérabilités|Schwachstellen|Вразливості|Уязвимости|漏洞|脆弱性|Vulnerabilidades|Vulnerabilità
All threats and vulnerabilities|Todas las amenazas y vulnerabilidades|Toutes les menaces et vulnérabilités|Alle Bedrohungen und Schwachstellen|Усі загрози та вразливості|Все угрозы и уязвимости|所有威胁和漏洞|すべての脅威と脆弱性|Todas as ameaças e vulnerabilidades|Tutte le minacce e vulnerabilità
Time window|Periodo|Période|Zeitraum|Період|Период|时间范围|期間|Período|Periodo
7 days|7 días|7 jours|7 Tage|7 днів|7 дней|7 天|7 日間|7 dias|7 giorni
14 days|14 días|14 jours|14 Tage|14 днів|14 дней|14 天|14 日間|14 dias|14 giorni
30 days|30 días|30 jours|30 Tage|30 днів|30 дней|30 天|30 日間|30 dias|30 giorni
Minimum sources|Mínimo de fuentes|Nombre minimal de sources|Mindestanzahl Quellen|Мінімум джерел|Минимум источников|最少来源数|最小情報源数|Mínimo de fontes|Minimo di fonti
Malware type|Tipo de malware|Type de logiciel malveillant|Malware-Typ|Тип шкідливого ПЗ|Тип вредоносного ПО|恶意软件类型|マルウェアの種類|Tipo de malware|Tipo di malware
Severity|Gravedad|Gravité|Schweregrad|Критичність|Критичность|严重程度|深刻度|Gravidade|Gravità
Critical|Crítica|Critique|Kritisch|Критична|Критическая|严重|緊急|Crítica|Critica
High|Alta|Élevée|Hoch|Висока|Высокая|高|高|Alta|Alta
Medium|Media|Moyenne|Mittel|Середня|Средняя|中|中|Média|Media
Low|Baja|Faible|Niedrig|Низька|Низкая|低|低|Baixa|Bassa
Informational|Informativa|Informative|Informativ|Інформаційна|Информационная|信息|情報|Informativa|Informativa
CISA catalog|Catálogo de CISA|Catalogue CISA|CISA-Katalog|Каталог CISA|Каталог CISA|CISA 目录|CISA カタログ|Catálogo da CISA|Catalogo CISA
Known exploited only|Solo explotadas conocidas|Exploitées connues uniquement|Nur bekannt ausgenutzte|Лише відомі експлуатовані|Только известные эксплуатируемые|仅已知被利用|悪用確認済みのみ|Somente exploradas conhecidas|Solo sfruttate note
ATT&CK tactic|Táctica ATT&CK|Tactique ATT&CK|ATT&CK-Taktik|Тактика ATT&CK|Тактика ATT&CK|ATT&CK 战术|ATT&CK 戦術|Tática ATT&CK|Tattica ATT&CK
Kind|Clase|Genre|Art|Вид|Вид|种类|種別|Classe|Genere
Weakness|Debilidad|Faiblesse|Schwachstellentyp|Слабкість|Слабость|弱点|脆弱性タイプ|Fraqueza|Debolezza
Category|Categoría|Catégorie|Kategorie|Категорія|Категория|类别|カテゴリ|Categoria|Categoria
Abstraction|Abstracción|Abstraction|Abstraktion|Рівень абстракції|Уровень абстракции|抽象级别|抽象度|Abstração|Astrazione
Observed|Observadas|Observées|Beobachtet|Помічені|Замеченные|已观察到|観測状況|Observadas|Osservate
Observed only|Solo observadas|Observées uniquement|Nur beobachtete|Лише помічені|Только замеченные|仅已观察到|観測済みのみ|Somente observadas|Solo osservate
MITRE mapping guidance|Guía de asignación de MITRE|Consignes de correspondance MITRE|MITRE-Zuordnungshinweise|Рекомендації MITRE щодо зіставлення|Рекомендации MITRE по сопоставлению|MITRE 映射指南|MITRE マッピング指針|Orientação de mapeamento MITRE|Indicazioni di mappatura MITRE
Retired entries|Entradas retiradas|Entrées retirées|Zurückgezogene Einträge|Вилучені записи|Отозванные записи|已停用条目|廃止項目|Entradas retiradas|Voci ritirate
Exclude retired|Excluir retiradas|Exclure les entrées retirées|Zurückgezogene ausschließen|Виключити вилучені|Исключить отозванные|排除已停用|廃止項目を除く|Excluir retiradas|Escludi ritirate
Include retired|Incluir retiradas|Inclure les entrées retirées|Zurückgezogene einschließen|Включити вилучені|Включить отозванные|包括已停用|廃止項目を含む|Incluir retiradas|Includi ritirate
Domain|Dominio|Domaine|Domain|Домен|Домен|域|ドメイン|Domínio|Dominio
URI path|Ruta URI|Chemin URI|URI-Pfad|Шлях URI|Путь URI|URI 路径|URI パス|Caminho URI|Percorso URI
Email|Correo|E-mail|E-Mail|Ел. пошта|Эл. почта|电子邮件|メール|E-mail|Email
Path|Ruta|Chemin|Pfad|Шлях|Путь|路径|パス|Caminho|Percorso
Registry|Registro|Registre|Registry|Реєстр|Реестр|注册表|レジストリ|Registro|Registro
Command line|Línea de comandos|Ligne de commande|Befehlszeile|Командний рядок|Командная строка|命令行|コマンドライン|Linha de comando|Riga di comando
Cert fingerprint|Huella de certificado|Empreinte de certificat|Zertifikat-Fingerabdruck|Відбиток сертифіката|Отпечаток сертификата|证书指纹|証明書フィンガープリント|Impressão digital do certificado|Impronta del certificato
Named pipe|Canalización con nombre|Canal nommé|Named Pipe|Іменований канал|Именованный канал|命名管道|名前付きパイプ|Pipe nomeado|Pipe con nome
Scheduled task|Tarea programada|Tâche planifiée|Geplante Aufgabe|Заплановане завдання|Запланированная задача|计划任务|スケジュールされたタスク|Tarefa agendada|Attività pianificata
Http header|Cabecera HTTP|En-tête HTTP|HTTP-Header|Заголовок HTTP|Заголовок HTTP|HTTP 标头|HTTP ヘッダー|Cabeçalho HTTP|Intestazione HTTP
Service name|Nombre del servicio|Nom du service|Dienstname|Назва служби|Имя службы|服务名称|サービス名|Nome do serviço|Nome del servizio
Script|Script|Script|Skript|Скрипт|Скрипт|脚本|スクリプト|Script|Script
Status|Estado|Statut|Status|Стан|Состояние|状态|状態|Status|Stato
Active|Activo|Actif|Aktiv|Активний|Активный|活跃|有効|Ativo|Attivo
Aging|Envejeciendo|Vieillissant|Alternd|Застаріває|Устаревает|老化中|経年|Envelhecendo|In invecchiamento
Expired|Caducado|Expiré|Abgelaufen|Прострочений|Истёкший|已过期|期限切れ|Expirado|Scaduto
Minimum confidence|Confianza mínima|Confiance minimale|Mindestkonfidenz|Мінімальна достовірність|Минимальная достоверность|最低置信度|最小確度|Confiança mínima|Affidabilità minima
Infrastructure|Infraestructura|Infrastructure|Infrastruktur|Інфраструктура|Инфраструктура|基础设施|インフラ|Infraestrutura|Infrastruttura
Indicators only|Solo indicadores|Indicateurs uniquement|Nur Indikatoren|Лише індикатори|Только индикаторы|仅指标|インジケーターのみ|Somente indicadores|Solo indicatori
Tagged infrastructure|Infraestructura etiquetada|Infrastructure étiquetée|Markierte Infrastruktur|Позначена інфраструктура|Помеченная инфраструктура|已标记的基础设施|タグ付きインフラ|Infraestrutura marcada|Infrastruttura etichettata
Proxy|Proxy|Proxy|Proxy|Проксі|Прокси|代理|プロキシ|Proxy|Proxy
Remote management|Gestión remota|Gestion à distance|Fernverwaltung|Віддалене керування|Удалённое управление|远程管理|リモート管理|Gerenciamento remoto|Gestione remota
Scanner|Escáner|Scanner|Scanner|Сканер|Сканер|扫描器|スキャナー|Scanner|Scanner
Phishing simulation|Simulación de phishing|Simulation d’hameçonnage|Phishing-Simulation|Симуляція фішингу|Симуляция фишинга|钓鱼模拟|フィッシング訓練|Simulação de phishing|Simulazione di phishing
Captured by|Capturado por|Capturé par|Erfasst durch|Отримано через|Получено через|捕获方式|取得元|Capturado por|Acquisito da
AI analysis|Análisis de IA|Analyse par IA|KI-Analyse|Аналіз ШІ|Анализ ИИ|AI 分析|AI 分析|Análise de IA|Analisi IA
Technique|Técnica|Technique|Technik|Техніка|Техника|技术|テクニック|Técnica|Tecnica
Indicator feed|Fuente de indicadores|Flux d’indicateurs|Indikator-Feed|Стрічка індикаторів|Лента индикаторов|指标源|インジケーターフィード|Feed de indicadores|Feed di indicatori
Article indicator table|Tabla de indicadores del artículo|Tableau d’indicateurs de l’article|Indikatortabelle im Artikel|Таблиця індикаторів у статті|Таблица индикаторов в статье|文章指标表|記事のインジケーター表|Tabela de indicadores do artigo|Tabella indicatori dell’articolo
Adjudicator|Adjudicador|Arbitre automatique|Automatische Prüfung|Автоматичний арбітр|Автоматический арбитр|自动裁定|自動判定|Adjudicador|Valutatore automatico
Analyst|Analista|Analyste|Analyst|Аналітик|Аналитик|分析师|アナリスト|Analista|Analista
Region|Región|Région|Region|Регіон|Регион|地区|地域|Região|Regione
Product type|Tipo de producto|Type de produit|Produkttyp|Тип продукту|Тип продукта|产品类型|製品の種類|Tipo de produto|Tipo di prodotto
Vendor type|Tipo de proveedor|Type d’éditeur|Herstellertyp|Тип постачальника|Тип поставщика|供应商类型|ベンダーの種類|Tipo de fornecedor|Tipo di fornitore
Tool type|Tipo de herramienta|Type d’outil|Werkzeugtyp|Тип інструмента|Тип инструмента|工具类型|ツールの種類|Tipo de ferramenta|Tipo di strumento
MITRE ID|ID de MITRE|ID MITRE|MITRE-ID|MITRE ID|MITRE ID|MITRE ID|MITRE ID|ID MITRE|ID MITRE
Format|Formato|Format|Format|Формат|Формат|格式|形式|Formato|Formato
Draft status|Estado de borrador|État de brouillon|Entwurfsstatus|Стан чернетки|Статус черновика|草稿状态|下書きの状態|Estado do rascunho|Stato bozza
Draft|Borrador|Brouillon|Entwurf|Чернетка|Черновик|草稿|下書き|Rascunho|Bozza
Published|Publicado|Publié|Veröffentlicht|Опубліковано|Опубликовано|已发布|公開済み|Publicado|Pubblicato
Archived|Archivado|Archivé|Archiviert|В архіві|В архиве|已归档|アーカイブ済み|Arquivado|Archiviato
Origin|Origen|Origine|Herkunft|Походження|Происхождение|来源|作成元|Origem|Origine
Locally authored|Creada localmente|Créée localement|Lokal erstellt|Створено локально|Создано локально|本地编写|ローカル作成|Criada localmente|Creata localmente
Imported|Importada|Importée|Importiert|Імпортовано|Импортировано|已导入|インポート|Importada|Importata
Source repository|Repositorio de origen|Dépôt source|Quell-Repository|Репозиторій-джерело|Исходный репозиторий|来源仓库|元リポジトリ|Repositório de origem|Repository di origine
ATT&CK technique ID|ID de técnica ATT&CK|ID de technique ATT&CK|ATT&CK-Technik-ID|ID техніки ATT&CK|ID техники ATT&CK|ATT&CK 技术 ID|ATT&CK テクニック ID|ID da técnica ATT&CK|ID tecnica ATT&CK
CVE ID|ID de CVE|ID CVE|CVE-ID|CVE ID|CVE ID|CVE ID|CVE ID|ID do CVE|ID CVE
Product|Producto|Produit|Produkt|Продукт|Продукт|产品|製品|Produto|Prodotto
Monitoring|En vigilancia|Sous surveillance|Überwachung|Під наглядом|Под наблюдением|监控中|監視中|Em monitoramento|In monitoraggio
Closed|Cerrada|Close|Geschlossen|Закрита|Закрыта|已关闭|終了|Encerrada|Chiusa
Historical|Histórica|Historique|Historisch|Історична|Историческая|历史|過去|Histórica|Storica
Watch mode|Modo de seguimiento|Mode de suivi|Beobachtungsmodus|Режим стеження|Режим наблюдения|关注模式|ウォッチモード|Modo de observação|Modalità di osservazione
Watching|Siguiendo|Suivi|Beobachtet|Стежу|Наблюдаю|关注中|ウォッチ中|Observando|In osservazione
Report template|Plantilla de informe|Modèle de rapport|Berichtsvorlage|Шаблон звіту|Шаблон отчёта|报告模板|レポートテンプレート|Modelo de relatório|Modello di report
Source name|Nombre de la fuente|Nom de la source|Quellenname|Назва джерела|Название источника|来源名称|ソース名|Nome da fonte|Nome della fonte
Links|Enlaces|Liens|Verknüpfungen|Посилання|Ссылки|链接|リンク|Links|Collegamenti
Entities|Entidades|Entités|Entitäten|Сутності|Сущности|实体|エンティティ|Entidades|Entità
Relationships|Relaciones|Relations|Beziehungen|Зв’язки|Связи|关系|関係|Relações|Relazioni
Proposed by|Propuesto por|Proposé par|Vorgeschlagen von|Запропоновано|Предложено|提议者|提案元|Proposto por|Proposto da
Duplicate review|Revisión de duplicados|Révision des doublons|Duplikatprüfung|Перевірка дублікатів|Проверка дубликатов|重复项审核|重複レビュー|Revisão de duplicatas|Revisione duplicati
Scan|Análisis|Analyse|Scan|Сканування|Сканирование|扫描|スキャン|Varredura|Scansione
Applied by|Aplicado por|Appliqué par|Angewendet von|Застосовано|Применено|应用者|適用者|Aplicado por|Applicato da
A person|Una persona|Une personne|Eine Person|Людина|Человек|人工|担当者|Uma pessoa|Una persona
Possible duplicates|Posibles duplicados|Doublons possibles|Mögliche Duplikate|Можливі дублікати|Возможные дубликаты|可能重复|重複の可能性|Possíveis duplicatas|Possibili duplicati
Orphans|Huérfanas|Orphelines|Verwaist|Без зв’язків|Без связей|孤立|孤立|Órfãs|Orfane
Linked|Vinculadas|Liées|Verknüpft|Пов’язані|Связанные|已关联|リンク済み|Vinculadas|Collegate
Needs review|Requiere revisión|À vérifier|Muss geprüft werden|Потребує перевірки|Требует проверки|待审核|要レビュー|Requer revisão|Da rivedere
Entity type|Tipo de entidad|Type d’entité|Entitätstyp|Тип сутності|Тип сущности|实体类型|エンティティの種類|Tipo de entidade|Tipo di entità
Threat actor|Actor de amenazas|Acteur de menace|Bedrohungsakteur|Зловмисник|Злоумышленник|威胁行为者|脅威アクター|Ator de ameaças|Attore di minaccia
Malware|Malware|Logiciel malveillant|Malware|Шкідливе ПЗ|Вредоносное ПО|恶意软件|マルウェア|Malware|Malware
Tool|Herramienta|Outil|Werkzeug|Інструмент|Инструмент|工具|ツール|Ferramenta|Strumento
Observable|Observable|Observable|Observable|Спостережуваний об’єкт|Наблюдаемый объект|可观测对象|観測データ|Observável|Osservabile
Campaign|Campaña|Campagne|Kampagne|Кампанія|Кампания|攻击活动|キャンペーン|Campanha|Campagna
Relationship verb|Verbo de la relación|Verbe de la relation|Beziehungsverb|Дієслово зв’язку|Глагол связи|关系动词|関係の動詞|Verbo da relação|Verbo della relazione
"""

internal val workbenchRows: Map<String, List<String>> by lazy {
    listOf(TABS, RECORDS, FILTERS).flatMap { it.trim().lines() }.map { it.split('|') }.associateBy { it.first() }
}
