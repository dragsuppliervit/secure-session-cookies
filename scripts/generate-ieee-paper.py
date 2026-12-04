import os
import docx
from docx import Document
from docx.shared import Inches, Pt
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
FIG_DIR = os.path.join(ROOT, 'docs', 'research', 'figures')
OUT_DOCX = os.path.join(ROOT, 'docs', 'research', 'HASSP_IEEE_Conference_Paper.docx')


def set_run_font(run, size_pt, bold=False, italic=False, small_caps=False, sub=False, sup=False):
    run.font.name = 'Times New Roman'
    run._element.rPr.rFonts.set(qn('w:eastAsia'), 'Times New Roman')
    run.font.size = Pt(size_pt)
    run.bold = bold
    run.italic = italic
    run.font.small_caps = small_caps
    run.font.subscript = sub
    run.font.superscript = sup


def set_para_spacing(p, before=0, after=3, line=1.05, first_indent_in=0.0, align=WD_ALIGN_PARAGRAPH.JUSTIFY):
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = line
    if first_indent_in:
        pf.first_line_indent = Inches(first_indent_in)
    pf.alignment = align


def add_rich_runs(p, segments, size_pt=10, bold=False):
    """
    segments: list of strings or tuples (text, flags_dict)
    flags_dict keys: italic, bold, sub, sup, small_caps
    """
    if isinstance(segments, str):
        r = p.add_run(segments)
        set_run_font(r, size_pt, bold=bold)
        return
    for seg in segments:
        if isinstance(seg, str):
            r = p.add_run(seg)
            set_run_font(r, size_pt, bold=bold)
        else:
            txt, flags = seg
            r = p.add_run(txt)
            set_run_font(
                r,
                size_pt,
                bold=flags.get('bold', bold),
                italic=flags.get('italic', False),
                small_caps=flags.get('small_caps', False),
                sub=flags.get('sub', False),
                sup=flags.get('sup', False),
            )


def set_cell_margins(cell, top=32, bottom=32, left=60, right=60):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for m, val in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        node = OxmlElement(f'w:{m}')
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)


def set_cell_borders(cell, top=None, bottom=None, left=None, right=None):
    tcPr = cell._tc.get_or_add_tcPr()
    tcBorders = OxmlElement('w:tcBorders')
    for side, spec in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        el = OxmlElement(f'w:{side}')
        if spec is None:
            el.set(qn('w:val'), 'none')
        else:
            el.set(qn('w:val'), spec.get('val', 'single'))
            el.set(qn('w:sz'), str(spec.get('sz', 4)))
            el.set(qn('w:space'), '0')
            el.set(qn('w:color'), spec.get('color', '000000'))
        tcBorders.append(el)
    tcPr.append(tcBorders)


def set_two_columns(section, space_in=0.25):
    sectPr = section._sectPr
    cols = sectPr.xpath('./w:cols')
    cols_el = cols[0] if cols else OxmlElement('w:cols')
    if not cols:
        sectPr.append(cols_el)
    cols_el.set(qn('w:num'), '2')
    cols_el.set(qn('w:sep'), '0')
    cols_el.set(qn('w:equalWidth'), '1')
    cols_el.set(qn('w:space'), str(int(space_in * 1440)))


def set_one_column(section):
    sectPr = section._sectPr
    cols = sectPr.xpath('./w:cols')
    cols_el = cols[0] if cols else OxmlElement('w:cols')
    if not cols:
        sectPr.append(cols_el)
    cols_el.set(qn('w:num'), '1')


def add_body(doc, segments, indent=True, after=3):
    p = doc.add_paragraph()
    set_para_spacing(p, before=0, after=after, line=1.05, first_indent_in=0.16 if indent else 0.0)
    add_rich_runs(p, segments, size_pt=10)
    return p


def add_heading1(doc, roman_title):
    p = doc.add_paragraph()
    set_para_spacing(p, before=8, after=3, line=1.05, align=WD_ALIGN_PARAGRAPH.CENTER)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(roman_title)
    set_run_font(r, 10, small_caps=True)
    return p


def add_heading2(doc, letter_title):
    p = doc.add_paragraph()
    set_para_spacing(p, before=6, after=2, line=1.05, align=WD_ALIGN_PARAGRAPH.LEFT)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(letter_title)
    set_run_font(r, 10, italic=True)
    return p


def add_heading5(doc, title):
    p = doc.add_paragraph()
    set_para_spacing(p, before=8, after=3, line=1.05, align=WD_ALIGN_PARAGRAPH.CENTER)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(title)
    set_run_font(r, 10, small_caps=True)
    return p


def add_equation(doc, segments, eq_num):
    p = doc.add_paragraph()
    set_para_spacing(p, before=4, after=4, line=1.05, align=WD_ALIGN_PARAGRAPH.LEFT)
    ts = p.paragraph_format.tab_stops
    ts.add_tab_stop(Inches(1.75), WD_TAB_ALIGNMENT.CENTER)
    ts.add_tab_stop(Inches(3.50), WD_TAB_ALIGNMENT.RIGHT)

    r_tab1 = p.add_run('\t')
    set_run_font(r_tab1, 10)
    add_rich_runs(p, segments, size_pt=10)
    r_tab2 = p.add_run(f'\t({eq_num})')
    set_run_font(r_tab2, 10)
    return p


def add_table_ieee(doc, table_num_roman, title_text, headers, rows, col_widths_in):
    p_num = doc.add_paragraph()
    set_para_spacing(p_num, before=6, after=1, line=1.0, align=WD_ALIGN_PARAGRAPH.CENTER)
    p_num.paragraph_format.keep_with_next = True
    r_num = p_num.add_run(f'TABLE {table_num_roman}')
    set_run_font(r_num, 8)

    p_title = doc.add_paragraph()
    set_para_spacing(p_title, before=0, after=3, line=1.0, align=WD_ALIGN_PARAGRAPH.CENTER)
    p_title.paragraph_format.keep_with_next = True
    r_title = p_title.add_run(title_text)
    set_run_font(r_title, 8, small_caps=True)

    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False

    rule_thick = {'val': 'single', 'sz': 8, 'color': '000000'}
    rule_thin = {'val': 'single', 'sz': 4, 'color': '000000'}

    hdr_row = tbl.rows[0]
    for j, h_seg in enumerate(headers):
        cell = hdr_row.cells[j]
        cell.width = Inches(col_widths_in[j])
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        set_cell_margins(cell, top=30, bottom=30, left=45, right=45)
        set_cell_borders(cell, top=rule_thick, bottom=rule_thin)
        p = cell.paragraphs[0]
        set_para_spacing(p, before=0, after=0, line=1.0, align=WD_ALIGN_PARAGRAPH.LEFT)
        add_rich_runs(p, h_seg, size_pt=8, bold=True)

    for i, row_data in enumerate(rows):
        row = tbl.rows[i + 1]
        is_last = i == len(rows) - 1
        for j, val in enumerate(row_data):
            cell = row.cells[j]
            cell.width = Inches(col_widths_in[j])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_margins(cell, top=24, bottom=24, left=45, right=45)
            set_cell_borders(cell, bottom=rule_thick if is_last else None)
            p = cell.paragraphs[0]
            set_para_spacing(p, before=0, after=0, line=1.0, align=WD_ALIGN_PARAGRAPH.LEFT)
            add_rich_runs(p, val, size_pt=8)

    sp = doc.add_paragraph()
    set_para_spacing(sp, before=0, after=3, line=0.5)


def add_figure_ieee(doc, img_filename, fig_num, caption_text, width_in=3.45):
    p_img = doc.add_paragraph()
    set_para_spacing(p_img, before=4, after=2, line=1.0, align=WD_ALIGN_PARAGRAPH.CENTER)
    p_img.paragraph_format.keep_with_next = True
    run_img = p_img.add_run()
    run_img.add_picture(os.path.join(FIG_DIR, img_filename), width=Inches(width_in))

    p_cap = doc.add_paragraph()
    set_para_spacing(p_cap, before=0, after=4, line=1.02, align=WD_ALIGN_PARAGRAPH.LEFT)
    r_cap = p_cap.add_run(f'Fig. {fig_num}. {caption_text}')
    set_run_font(r_cap, 8)


def add_full_width_figure_section(doc, img_filename, fig_num, caption_text, width_in=6.85):
    sec_wide = doc.add_section(WD_SECTION.CONTINUOUS)
    sec_wide.top_margin = Inches(0.75)
    sec_wide.bottom_margin = Inches(1.0)
    sec_wide.left_margin = Inches(0.625)
    sec_wide.right_margin = Inches(0.625)
    set_one_column(sec_wide)

    add_figure_ieee(doc, img_filename, fig_num, caption_text, width_in=width_in)

    sec_two = doc.add_section(WD_SECTION.CONTINUOUS)
    sec_two.top_margin = Inches(0.75)
    sec_two.bottom_margin = Inches(1.0)
    sec_two.left_margin = Inches(0.625)
    sec_two.right_margin = Inches(0.625)
    set_two_columns(sec_two)


def add_reference(doc, num, text):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(0)
    pf.space_after = Pt(2)
    pf.line_spacing = 1.02
    pf.left_indent = Inches(0.22)
    pf.first_line_indent = Inches(-0.22)
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    r = p.add_run(f'[{num}] {text}')
    set_run_font(r, 8)


# Shorthand symbol helpers
IT = lambda s: (s, {'italic': True})
SUB = lambda s: (s, {'sub': True})
ISUB = lambda s: (s, {'italic': True, 'sub': True})
KDEV = [IT('K'), SUB('dev')]
KSESS_N = [IT('K'), SUB('sess,'), ISUB('n')]
KSESS_N1 = [IT('K'), SUB('sess,'), ISUB('n'), SUB('+1')]
TSRV = [IT('t'), SUB('srv')]
TIDLE = [IT('t'), SUB('idle')]
TREC = [IT('t'), SUB('rec')]
TABS = [IT('t'), SUB('abs')]
WREC = [IT('W'), SUB('rec')]
DPAST = ['\u0394', SUB('past')]
DSKEW = ['\u0394', SUB('skew')]


def build_paper():
    doc = Document()

    # Section 0: US-Letter, 1-column Title + Horizontal Author Grid
    sec0 = doc.sections[0]
    sec0.page_width = Inches(8.5)
    sec0.page_height = Inches(11.0)
    sec0.top_margin = Inches(0.75)
    sec0.bottom_margin = Inches(1.0)
    sec0.left_margin = Inches(0.625)
    sec0.right_margin = Inches(0.625)
    set_one_column(sec0)

    p_title = doc.add_paragraph()
    set_para_spacing(p_title, before=0, after=10, line=1.08, align=WD_ALIGN_PARAGRAPH.CENTER)
    r_title = p_title.add_run(
        'Hybrid Adaptive Secure Session Protocol With Browser Key Binding and Regenerative Session Recovery'
    )
    set_run_font(r_title, 24)

    author_tbl = doc.add_table(rows=1, cols=3)
    author_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    author_tbl.autofit = False
    author_placeholders = [
        ('1st Given Name Surname', 'Dept. of Computer Science & Engineering', 'Name of Organization / College', 'City, Country', 'email1@institution.edu'),
        ('2nd Given Name Surname', 'Dept. of Computer Science & Engineering', 'Name of Organization / College', 'City, Country', 'email2@institution.edu'),
        ('3rd Given Name Surname', 'Dept. of Computer Science & Engineering', 'Name of Organization / College', 'City, Country', 'email3@institution.edu'),
    ]
    for idx, (name, dept, org, city, email) in enumerate(author_placeholders):
        cell = author_tbl.rows[0].cells[idx]
        cell.width = Inches(2.41)
        set_cell_margins(cell, top=16, bottom=36, left=36, right=36)
        set_cell_borders(cell)
        p = cell.paragraphs[0]
        set_para_spacing(p, before=0, after=6, line=1.05, align=WD_ALIGN_PARAGRAPH.CENTER)
        r_n = p.add_run(name + '\n')
        set_run_font(r_n, 11)
        r_d = p.add_run(f'{dept}\n{org}\n{city}\n')
        set_run_font(r_d, 10, italic=True)
        r_e = p.add_run(email)
        set_run_font(r_e, 9)

    # Section 1: Two-Column IEEE Body
    sec1 = doc.add_section(WD_SECTION.CONTINUOUS)
    sec1.top_margin = Inches(0.75)
    sec1.bottom_margin = Inches(1.0)
    sec1.left_margin = Inches(0.625)
    sec1.right_margin = Inches(0.625)
    set_two_columns(sec1)

    # Abstract (9 pt bold, no symbols or citations)
    p_abs = doc.add_paragraph()
    set_para_spacing(p_abs, before=2, after=4, line=1.04)
    r_abs_h = p_abs.add_run('Abstract\u2014')
    set_run_font(r_abs_h, 9, bold=True, italic=True)
    r_abs_b = p_abs.add_run(
        'Conventional web applications rely on opaque bearer session cookies that remain valid if copied '
        'prior to expiration, while short inactivity timeouts force users to repeat full password logins. '
        'This paper presents the design, implementation, and evaluation of the Hybrid Adaptive Secure Session '
        'Protocol (HASSP), an application-level session management protocol integrating dual-privilege opaque '
        'cookies, non-exportable browser P-256 key possession, canonical signed request proofs, transactional '
        'replay prevention, and Regenerative Session Recovery (RSR). Upon idle expiration, HASSP revokes '
        'access credentials while retaining a bounded recovery capability that restores safe user context only '
        'after WebAuthn user verification and atomic regeneration of the session identifier, access token, '
        'recovery token, and per-generation session key without extending absolute expiry. We implement the '
        'complete prototype using Fastify, React, Web Crypto, SimpleWebAuthn, and PostgreSQL 18.4, and '
        'evaluate it against a conventional bearer-cookie baseline in a two-window demonstrator. Automated '
        'PostgreSQL integration and negative security tests pass across 18 suites covering replay, '
        'old-generation rejection, concurrent rotation races, and workspace isolation. Across 100 sequential '
        'reads, HASSP exhibits a median server latency of 25.61 ms compared with 13.66 ms for the baseline, '
        'adding 539 bytes of request proof overhead while blocking cookie-only replay and old-generation reuse.'
    )
    set_run_font(r_abs_b, 9, bold=True)

    p_kw = doc.add_paragraph()
    set_para_spacing(p_kw, before=0, after=6, line=1.04)
    r_kw_h = p_kw.add_run('Keywords\u2014')
    set_run_font(r_kw_h, 9, bold=True, italic=True)
    r_kw_b = p_kw.add_run(
        'session management, proof of possession, WebAuthn, regenerative session recovery, '
        'dual-credential architecture, replay prevention'
    )
    set_run_font(r_kw_b, 9, bold=True)

    # I. INTRODUCTION
    add_heading1(doc, 'I. Introduction')
    add_body(
        doc,
        'Web session management presents a persistent tradeoff between security exposure and user friction. '
        'Standard bearer session cookies, even when hardened with Secure, HttpOnly, SameSite=Strict, and '
        '__Host- prefix attributes alongside same-origin checks [1]\u2013[3], authorize requests solely by '
        'possession of an opaque secret. If a bearer cookie is intercepted prior to expiration, an attacker can '
        'replay it from another client until server expiry. Conversely, short inactivity timeouts (such as 60 s '
        'to 180 s in financial portals) limit the exposure window but disrupt legitimate workflows by forcing '
        'repeated password re-entry.'
    )
    add_body(
        doc,
        'Established standards address complementary pieces of this problem. OAuth 2.0 Demonstrating Proof-of-Possession '
        '(DPoP) binds access tokens to asymmetric client keys [4], WebAuthn provides phishing-resistant user '
        'verification (UV) [5], and Device Bound Session Credentials (DBSC) propose native browser-level cookie '
        'refresh [6]. However, browser-level protocols remain under standardization and do not alone specify a '
        'fail-closed application session lifecycle that revokes active access on inactivity and atomically rotates '
        'every session-specific identifier, secret, and signing key upon verified recovery.'
    )
    add_body(
        doc,
        'To evaluate such a lifecycle concretely, we design and implement the Hybrid Adaptive Secure Session '
        'Protocol (HASSP) with Regenerative Session Recovery (RSR) in a single-origin simulated banking demonstrator. '
        'We do not claim novelty over underlying cryptographic primitives, nor defense against compromised endpoints '
        'or same-origin cross-site scripting (XSS). Our contributions are: '
        '(1) an application-layer dual-credential protocol separating short-lived access tokens (AT) from non-access '
        'recovery tokens (RT) with canonical signed proofs; '
        '(2) an atomic PostgreSQL transaction model for RSR that revokes prior generations, enforces unique session '
        'keys, preserves immutable absolute expiry, and resolves concurrent rotation races; and '
        '(3) an observable two-window prototype (Server Console and Dummy Bank Client) evaluated against a '
        'hardened bearer-cookie baseline across negative security tests and request benchmarks.'
    )

    # II. RELATED WORK AND THREAT MODEL
    add_heading1(doc, 'II. Related Work and Threat Model')
    add_heading2(doc, 'A. Comparison With Existing Standards')
    add_body(
        doc,
        'HASSP adheres strictly to established security guidelines without custom ciphers or non-standard cookie '
        'flags. Cookie scoping follows RFC 6265 and OWASP session and cross-site request forgery controls [1]\u2013[3]. '
        'Request proofs adopt the sender-constrained principles of RFC 9449 [4] and RFC 9700 [7], while lifecycle '
        'reauthentication and time-limited recovery align with NIST SP 800-63B-4 guidelines [8]. Payloads serialize '
        'deterministically using RFC 8785 JSON Canonicalization Scheme (JCS) [9], and private signing keys reside '
        'as non-exportable handles in the W3C Web Cryptography API [10] inside unmodified browsers. Table I summarizes '
        'how HASSP complements these mechanisms.'
    )

    add_table_ieee(
        doc, 'I', 'Comparison With Existing Session Mechanisms',
        ['Capability', 'Hardened Cookies [1]', 'OAuth DPoP [4]', 'W3C DBSC [6]', 'HASSP-RSR'],
        [
            ['Request Key Binding', 'No', 'Yes (header)', 'Cookie refresh only', 'Yes (11-field JCS)'],
            ['Separate Non-Access RT', 'No', 'OAuth RT (separate)', 'Bound refresh', 'Yes (CONTROL only)'],
            ['Idle Dormancy + UV Resume', 'Logout', 'App-defined', 'Silent refresh', 'Yes (300 s + UV)'],
            ['Full SID/Keys Rotation', 'Optional login', 'Token only', 'Secret only', 'Atomic gen n+1'],
            ['Immutable Hard Expiry', 'Server logic', 'Client-agnostic', 'Session-based', 'DB trigger enforced'],
            ['Unmodified Browser Run', 'Yes', 'Yes', 'Draft API', 'Yes (WebCrypto+IDB)'],
        ],
        [1.00, 0.56, 0.56, 0.62, 0.76]
    )

    add_heading2(doc, 'B. Threat Model, Assumptions, and Residual Risks')
    add_body(
        doc,
        'We consider four active threat classes in a single-origin HTTPS origin: '
        '(1) a cookie-only attacker possessing copied AT or RT cookies without the browser non-exportable key; '
        '(2) a replay attacker capturing and re-transmitting a valid signed request; '
        '(3) a stale-generation attacker replaying pre-rotation tokens or keys after RSR; and '
        '(4) a cross-tenant or privilege-escalation actor targeting another workspace or controller endpoint.'
    )
    add_body(
        doc,
        'Trusted components are TLS transport, the Fastify server, PostgreSQL transactional constraints, and '
        'standard browser storage isolation. Because same-origin XSS scripts share DOM execution privilege, they '
        'can invoke existing Web Crypto signing handles without exporting keys; similarly, an intercepted valid '
        'request raced ahead of the legitimate sender could win the first replay slot. Finally, because platform '
        'passkeys may synchronize across user devices, the browser-stored device key ensures per-profile continuity '
        'rather than physical hardware attestation.'
    )

    # III. HASSP PROTOCOL ARCHITECTURE
    add_heading1(doc, 'III. HASSP Protocol Architecture')
    add_body(
        doc,
        'Fig. 1 presents the single-origin deployment topology separating three isolated browser profiles: '
        'Profile A (Traditional bearer baseline), Profile B (HASSP), and Profile C (Controller observing the Server '
        'Console). All profiles traverse Caddy HTTPS to a single Fastify modular monolith backed by PostgreSQL 18.4.'
    )
    add_figure_ieee(
        doc, 'fig1_architecture.png', 1,
        'Single-origin HTTPS system topology, isolated browser profiles (A, B, C), Fastify modular monolith, and PostgreSQL 18.4 persistence.',
        width_in=3.45
    )

    add_heading2(doc, 'A. Dual-Credential Architecture and Key Hierarchy')
    add_body(
        doc,
        [
            'HASSP splits session authority across two 32-byte cookies generated via a cryptographically secure '
            'pseudorandom number generator (CSPRNG) and stored solely as SHA-256 digests in PostgreSQL, paired with '
            'two independent non-exportable ECDSA P-256 browser keypairs. The device keypair (', *KDEV,
            ') identifies the browser profile and persists across normal recoveries. Each generation ', IT('n'),
            ' generates a fresh session keypair (', *KSESS_N, ') distinct from ', *KDEV,
            ' and all prior session keys in that family, enforced by a unique database constraint on RFC 7638 JSON '
            'Web Key (JWK) thumbprints [11].'
        ]
    )

    add_table_ieee(
        doc, 'II', 'HASSP Credential and Proof Purpose Matrix',
        ['Purpose', 'Cookie', 'Signing Key', 'Allowed States & Effect'],
        [
            ['ACCESS', 'AT', ['Session ', *KSESS_N], 'ACTIVE; bank reads/writes'],
            ['ACTIVITY', 'AT', ['Session ', *KSESS_N], 'ACTIVE; explicit user idle reset'],
            ['CONTROL', 'RT', ['Device ', *KDEV], 'ACTIVE/DORMANT/LOCKED; status/logout'],
            ['RENEW_*', 'RT', ['Session ', *KSESS_N], 'ACTIVE; rotates AT only (no UV)'],
            ['RECOVER_*', 'RT', ['Device ', *KDEV], 'DORMANT/RECOVERING; full RSR + UV'],
            ['UNLOCK_*', 'RT', ['Device ', *KDEV], 'LOCKED/RECOVERING; full RSR + UV'],
            ['STEP_UP_*', 'AT', ['Session ', *KSESS_N], 'ACTIVE; full rotation + transfer grant'],
        ],
        [0.82, 0.45, 0.93, 1.30]
    )

    add_body(
        doc,
        'As shown in Table II, AT (HASSP1.A.<b64url32>, 120 s time-to-live (TTL)) authorizes protected banking '
        'routes, whereas RT (HASSP1.R.<b64url32>, capped at the 900 s family ceiling) never authorizes financial '
        'data. Presenting RT to any banking handler or mismatching the route proof purpose fails closed with HTTP 401.'
    )

    add_heading2(doc, 'B. Canonical Signed Proofs and Fail-Closed Verification')
    add_body(
        doc,
        [
            'Every guarded request includes an X-HASSP-Proof header formatted as base64url(UTF8(JCS(', IT('P'),
            '))) concatenated by a period with a 64-byte IEEE P1363 ECDSA P-256 SHA-256 signature. Payload ', IT('P'),
            ' fixes 11 fields: protocol version ', IT('v'), '=1, allowlisted purpose, public session identifier (SID), '
            'generation ', IT('n'), ', public credential identifier (CID), uppercase HTTP method, origin, raw '
            'origin-form target (pathname plus query), SHA-256 digest of raw body bytes, Unix second timestamp ',
            IT('iat'), ', and UUIDv4 request identifier ', IT('rid'), '. As shown in Fig. 2, server middleware captures '
            'raw body bytes before JSON parsing, rejects duplicate headers or cookies, checks strict JCS byte equality '
            'against re-canonicalized ', IT('P'), ', and verifies freshness against server time ', *TSRV, ' via (1):'
        ]
    )
    add_equation(doc, [*TSRV, ' \u2212 ', *DPAST, ' \u2264 ', IT('iat'), ' \u2264 ', *TSRV, ' + ', *DSKEW], 1)
    add_body(
        doc,
        [
            'where ', *DPAST, ' = 15 s and ', *DSKEW, ' = 5 s. Crucially, Stage 6 inserts (generation_id, ', IT('rid'),
            ') into the request_proofs ledger using ON CONFLICT DO NOTHING strictly after ECDSA signature '
            'verification (Stage 4) and row-locked deadline checks (Stage 5). Consequently, unauthenticated floods '
            'never consume legitimate request identifiers or increment family risk.'
        ],
        indent=False
    )
    add_figure_ieee(
        doc, 'fig_proof_pipeline.png', 2,
        'Canonical X-HASSP-Proof wire format and six-stage fail-closed verification and replay prevention pipeline.',
        width_in=3.45
    )

    add_heading2(doc, 'C. Server State Machine and Regenerative Session Recovery')
    add_body(
        doc,
        'Fig. 3 depicts the authoritative lifecycle. Initial sign-in issues a temporary login transaction cookie '
        '(__Host-HASSP-LT, 180 s TTL) allowing WebAuthn registration only after password check when no active '
        'passkey exists for that user. Subsequent sign-ins always require WebAuthn UV assertions (userVerification="required").'
    )
    add_figure_ieee(
        doc, 'fig2_state_machine.png', 3,
        'HASSP server-enforced session family state machine and bounded deadlines.',
        width_in=3.45
    )
    add_body(
        doc,
        [
            'Inside a per-family PostgreSQL FOR UPDATE lock, guarded requests normalize deadlines prior to route '
            'authorization. When inactivity passes idle_deadline (60 s default), the family transitions to DORMANT, '
            'revokes AT, and sets recovery deadline ', *TREC, ' bounded by (2):'
        ]
    )
    add_equation(doc, [*TREC, ' = min(', *TIDLE, ' + ', *WREC, ', ', *TABS, ')'], 2)
    add_body(
        doc,
        [
            'where ', *WREC, ' = 300 s and ', *TABS, ' equals immutable creation time plus 900 s. Notably, ', *TREC,
            ' anchors to the original ', *TIDLE, ' rather than detection time, and the dormant transition commits '
            'even when denying HTTP 403 SESSION_DORMANT.'
        ],
        indent=False
    )
    add_body(
        doc,
        [
            'Fig. 4 traces the 10-step RSR protocol. After verifying RT and ', *KDEV, ' on /recovery/start, the '
            'server moves DORMANT to RECOVERING and issues a 30 s single-use OperationChallengeMessage binding '
            'challengeId, workspace, user, family, generation, ', *KDEV, ' thumbprint, proposed ', *KSESS_N1,
            ' thumbprint, and the SHA-256 hash of the WebAuthn challenge. On /recovery/complete, the client supplies '
            'dual signatures (', *KDEV, ' and ', *KSESS_N1, ') and the UV assertion. In one atomic transaction, the '
            'server validates UV, consumes the challenge, revokes generation ', IT('n'), ', creates generation ',
            IT('n'), '+1 with new SID, AT, RT, and ', *KSESS_N1, ', resets idle_deadline without changing ', *TABS,
            ', and logs ROTATION_COMMITTED before returning Set-Cookie headers.'
        ]
    )
    add_figure_ieee(
        doc, 'fig3_rsr_sequence.png', 4,
        'Regenerative Session Recovery (RSR) sequence across browser SDK, WebAuthn authenticator, Fastify, and PostgreSQL.',
        width_in=3.45
    )

    add_heading2(doc, 'D. Adaptive Risk Policy and Step-Up Transfers')
    add_body(
        doc,
        [
            'HASSP computes a bounded risk score ', IT('R'), ' in [0, 100] exclusively on verified requests over a '
            '5-minute window combining coarse HMAC IP-prefix shifts (+10), User-Agent changes (+15), high verified '
            'burst rates (+20), and verified recovery failures (+30), defined in (3):'
        ]
    )
    add_equation(doc, [
        IT('R'), ' = min(100, ',
        IT('w'), SUB('ip'), ' + ', IT('w'), SUB('ua'), ' + ',
        IT('w'), SUB('rate'), ' + ', IT('w'), SUB('fail'), ')'
    ], 3)
    add_body(
        doc,
        [
            'Table III lists the policy thresholds: HIGH risk (50\u201379) locks the family until UV unlock, while '
            'CRITICAL (\u226580) terminates it irreversibly. Simulated transfers prepare a JCS-hashed intent via '
            '/transfer/prepare; HASSP step-up rotates generation ', IT('n'), '+1 and attaches a single-use 60 s '
            'grant consumed atomically with balance idempotency checks.'
        ],
        indent=False
    )

    add_table_ieee(
        doc, 'III', 'Explainable Adaptive Risk Policy Thresholds',
        [['Score ', IT('R')], 'Level', 'Server Enforcement Action'],
        [
            ['0 \u2013 19', 'LOW', 'Allow; standard idle/access policy'],
            ['20 \u2013 49', 'MEDIUM', 'Allow reads and log; UV required on recovery/step-up'],
            ['50 \u2013 79', 'HIGH', 'Lock family, revoke AT; UV unlock rotation required'],
            ['80 \u2013 100', 'CRITICAL', 'Terminate family; full sign-in required'],
        ],
        [0.65, 0.68, 2.17]
    )

    # IV. PROTOTYPE IMPLEMENTATION AND DEMONSTRATOR
    add_heading1(doc, 'IV. Prototype Implementation and Demonstrator')
    add_heading2(doc, 'A. Monorepo Architecture and Persistence Invariants')
    add_body(
        doc,
        'The prototype is built as a TypeScript pnpm monorepo comprising @hassp/protocol (schemas, RFC 8785 JCS, '
        'proof validation), @hassp/client-sdk (IndexedDB CryptoKey storage, Web Locks and BroadcastChannel tab '
        'synchronization, and single-retry AT renewal for safe GETs), @hassp/server (Fastify v5, Argon2id '
        'per RFC 9106 [12], SimpleWebAuthn v14, pg/Drizzle), and @hassp/client (React 19, Vite 8, Tailwind CSS). '
        'Across 18 PostgreSQL tables, every tenant record enforces composite foreign keys (workspace_id, id), '
        'triggers reject mutations to absolute_expires_at, and partial unique indexes guarantee at most one CURRENT '
        'generation per family. No raw tokens, passwords, or private keys appear in JSON responses or Pino logs.'
    )

    add_heading2(doc, 'B. Two-Window Classroom Demonstrator')
    add_body(
        doc,
        'The classroom demonstrator splits into two visible windows across Profiles A, B, and C: Profile C inspects '
        'live guard decisions (distinguishing PASS, FAIL, and NOT_APPLICABLE for baseline proofs) via bounded '
        'Server-Sent Events (SSE) with polling fallback and an isolated seven-case synthetic HTTP lab runner '
        '(Fig. 5), while Profiles A and B operate the minimal Dummy Bank Client (Fig. 6) in separate profile stores.'
    )

    sec_wide = doc.add_section(WD_SECTION.CONTINUOUS)
    sec_wide.top_margin = Inches(0.75)
    sec_wide.bottom_margin = Inches(1.0)
    sec_wide.left_margin = Inches(0.625)
    sec_wide.right_margin = Inches(0.625)
    set_one_column(sec_wide)

    add_figure_ieee(
        doc, 'fig5_ui_console.png', 5,
        'Prototype Server Console (Profile C) displaying real-time guard check evaluations, masked cookie issuance policies, and committed before/after RSR generation rotation from Generation 1 to Generation 2 (rendered from the compiled React interface with sanitized fixture DTOs).',
        width_in=6.75
    )
    add_figure_ieee(
        doc, 'fig6_ui_bank_states.png', 6,
        'Minimal Dummy Bank Client (Profile B) rendered from the compiled React SPA: (a) Active state showing simulated balance and restored history after RSR; (b) Dormant state clearing sensitive DOM state and prompting WebAuthn recovery.',
        width_in=6.65
    )

    sec_two = doc.add_section(WD_SECTION.CONTINUOUS)
    sec_two.top_margin = Inches(0.75)
    sec_two.bottom_margin = Inches(1.0)
    sec_two.left_margin = Inches(0.625)
    sec_two.right_margin = Inches(0.625)
    set_two_columns(sec_two)

    # V. SECURITY AND PERFORMANCE EVALUATION
    add_heading1(doc, 'V. Security and Performance Evaluation')
    add_heading2(doc, 'A. Automated Security and Concurrency Verification')
    add_body(
        doc,
        'Evaluation ran on Node v24.19.0 against PostgreSQL 18.4 using Fastify HTTP injection and software-backed '
        'P-256 WebAuthn keys verified by unmodified SimpleWebAuthn server handlers. All 8 unit tests (validating '
        'Web Crypto P1363 interoperability and rejecting DER signatures) and all 10 multi-scenario integration and '
        'negative security suites passed, covering 42 of 48 defined verification cases (Table IV).'
    )

    add_table_ieee(
        doc, 'IV', 'Summary of Verified Security and Concurrency Cases',
        ['Test Group (IDs)', 'Level & Mechanism', 'Observed Outcome'],
        [
            ['Crypto & JCS (T26, G02)', 'Unit (Web Crypto/Node)', '8/8 PASS; DER & dup keys rejected'],
            ['Cookie Copy & Purpose (T03, T19)', 'Security + Lab HTTP', 'PASS; Trad 200 vs HASSP 401'],
            ['Replay & Tampering (T04, T18, T25)', 'Security (Postgres)', 'PASS; 2nd rid rejected 409'],
            ['Dormancy & RSR (T05\u2013T08, T11\u2013T14)', 'Integration (Postgres)', 'PASS; 403 persisted; gen+1'],
            ['Concurrent Races (T16, T44)', '2-Conn Promise.all', 'PASS; [200, 409] single winner'],
            ['UV=false & Re-Enroll (T10, T23, T45)', 'Security + SimpleWebAuthn', 'PASS; 401/400 fail-closed'],
            ['Risk Lock & Isolation (T17, T27\u201334)', 'Security (Postgres)', 'PASS; score>=50 locks; reset isolated'],
            ['Browser CA & Hardware UV (T46\u201347)', 'Playwright / Manual', 'BLOCKED/NOT RUN (pending CA trust)'],
        ],
        [1.15, 1.05, 1.30]
    )

    add_body(
        doc,
        'Parallel database transactions for recovery completion (T16) and transfer confirmation (T44) yielded exact '
        '[200, 409] race outcomes with one active generation and one balance debit. Five consecutive unauthenticated '
        'proof failures (T33) returned HTTP 401 while keeping family risk_score at 0. Browser end-to-end runs on '
        'https://hassp.localhost:8443 remain blocked on ERR_CERT_AUTHORITY_INVALID awaiting user root-CA trust approval, '
        'and hardware biometric trials (T46) remain a separate manual gate.'
    )

    add_heading2(doc, 'B. Measured Latency, Wire, and Storage Overhead')
    add_body(
        doc,
        'Across 100 sequential GET /banking/:mode/account requests after 10 warmup calls on identical dummy accounts '
        '(Fig. 7 and Table V), the Traditional path achieved 13.66 ms median latency (p95: 26.18 ms) versus 25.61 ms '
        'for HASSP (p95: 30.80 ms)\u2014adding 11.95 ms per request for JCS canonicalization, P-256 verification, '
        'replay insertion, and row locking. Client/Node P-256 signing averaged 0.50 ms median (0.70 ms p95), and '
        'software-WebAuthn RSR took 91.74 ms end-to-end. Wire headers grew from 120 B (Traditional) to 738 B '
        '(199 B cookies plus 539 B X-HASSP-Proof). PostgreSQL storage remained compact at 352.3 kB for security_events, '
        '114.7 kB for session_generations, and 106.5 kB for request_proofs.'
    )
    add_figure_ieee(
        doc, 'fig4_benchmarks.png', 7,
        'Measured server latency (a) and HTTP request header overhead (b) across 100 sequential reads after 10 warmup requests.',
        width_in=3.45
    )

    add_table_ieee(
        doc, 'V', 'Measured Prototype Overhead (n = 100 Reads, Local Stack)',
        ['Metric', 'Traditional Baseline', 'HASSP Prototype'],
        [
            ['GET Latency (Median / p95)', '13.66 ms / 26.18 ms', '25.61 ms / 30.80 ms'],
            ['P-256 Proof Signing (Med / p95)', 'N/A', '0.50 ms / 0.70 ms'],
            ['RSR Regeneration (Software UV)', 'Full Password Login', '91.74 ms (end-to-end)'],
            ['Request Cookie + Proof Bytes', '120 B + 0 B', '199 B + 539 B (738 B)'],
            ['Replay & Gen Ledger (Postgres)', '1 session table (no proofs)', '221.2 kB (gen + proofs)'],
        ],
        [1.25, 1.05, 1.20]
    )

    add_body(
        doc,
        'As an experimental caveat, Traditional sign-in and transfer checks rely on Argon2id password hashing [12] '
        'rather than WebAuthn UV; accordingly, interactive biometric or PIN completion times in physical browsers '
        'will exceed the 91.74 ms software-WebAuthn measurement.'
    )

    # VI. LIMITATIONS AND FUTURE WORK
    add_heading1(doc, 'VI. Limitations and Future Work')
    add_body(
        doc,
        'Four limitations apply to this prototype. First, same-origin XSS scripts can still exercise non-exportable '
        'Web Crypto keys within the compromised tab, motivating strict Content Security Policy headers. Second, the '
        'risk weights in (3) are uncalibrated educational heuristics. Third, trusted-CA Chromium acceptance (U01\u2013U21) '
        'and physical hardware UV tests (T46) await explicit host CA trust. Fourth, cloud cold-start latency and SSE '
        'reconnect behavior remain to be profiled on managed Render and Neon deployments.'
    )

    # VII. CONCLUSION
    add_heading1(doc, 'VII. Conclusion')
    add_body(
        doc,
        'We designed, built, and evaluated HASSP with Regenerative Session Recovery, uniting __Host- cookies, '
        'non-exportable P-256 browser keys, RFC 8785 JCS request proofs, WebAuthn user verification, and row-locked '
        'PostgreSQL transactions. The prototype prevents cookie-only replay and pre-rotation credential reuse with a '
        '+11.95 ms median read overhead and 539 B proof header cost, passing all 42 automated security, isolation, '
        'and concurrency checks.'
    )

    # ACKNOWLEDGMENT & REFERENCES
    add_heading5(doc, 'Acknowledgment')
    add_body(
        doc,
        'The authors thank the faculty advisors of the Department of Computer Science and Engineering for guidance '
        'on threat modeling, cryptographic verification, and experimental methodology.',
        indent=False
    )

    add_heading5(doc, 'References')
    refs = [
        'A. Barth, "HTTP State Management Mechanism," IETF RFC 6265, Apr. 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6265',
        'OWASP Foundation, "Session Management Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
        'OWASP Foundation, "Cross-Site Request Forgery Prevention Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
        'D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)," IETF RFC 9449, Sep. 2023. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9449',
        'J. Hodges, J. C. Jones, M. B. Jones, A. Kumar, and E. Lundberg, Eds., "Web Authentication: An API for accessing Public Key Credentials Level 2," W3C Recommendation, Apr. 2021. [Online]. Available: https://www.w3.org/TR/webauthn-2/',
        'W3C WebAppSec Working Group, "Device Bound Session Credentials (DBSC)," W3C Draft Specification. [Online]. Available: https://w3c.github.io/webappsec-dbsc/',
        'T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, "Best Current Practice for OAuth 2.0 Security," IETF RFC 9700, Jan. 2025. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9700',
        'D. Temoshok, J. Fenton, Y.-Y. Choong, N. Lefkovitz, A. Regenscheid, and J. Richer, "Digital Identity Guidelines: Authentication and Authenticator Management," NIST Special Publication 800-63B-4, Jul. 2025. [Online]. Available: https://pages.nist.gov/800-63-4/sp800-63b.html',
        'A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," IETF RFC 8785, Jun. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8785',
        'M. Watson, Ed., "Web Cryptography API," W3C Recommendation, Jan. 2017. [Online]. Available: https://www.w3.org/TR/WebCryptoAPI/',
        'M. Jones and N. Sakimura, "JSON Web Key (JWK) Thumbprint," IETF RFC 7638, Sep. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7638',
        'A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications," IETF RFC 9106, Sep. 2021. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9106',
    ]
    for idx, ref in enumerate(refs, start=1):
        add_reference(doc, idx, ref)

    doc.save(OUT_DOCX)
    print(f'Saved IEEE paper to {OUT_DOCX}')


if __name__ == '__main__':
    build_paper()
