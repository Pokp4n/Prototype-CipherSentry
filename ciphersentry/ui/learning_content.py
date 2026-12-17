"""Learning Centre content (M7-C.2): six modules and a five-question knowledge check.

Qt-free static data only. Nothing here reads files, records, settings or the
controller, and nothing is computed from user data. Lesson numbers that restate
code facts (points, thresholds, window, sample sizes, chi-square guardrails) are
taken from the engine and evidence modules, so the lessons cannot drift from the
code. Text comes from the approved M7 design handover (Lessons_and_Quiz.md) with
the owner-approved rewordings LC-OD-2 and additions LC-OD-16.

Three kinds of content are kept apart and labelled: lesson text, educational
examples (illustrative values, never recorded evidence) and historical project
research (offline results, never live detection or detector accuracy).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..block_entropy import BLOCK_SIZE, MAX_BLOCKS, MAX_SAMPLE_BYTES
from ..chi_square import DEGREES_OF_FREEDOM, MIN_SAMPLE_BYTES, P_THRESHOLD
from ..engine import DEFAULT_WEIGHTS, RiskConfig
from ..file_header import WINDOW_BYTES

_DEFAULTS = RiskConfig()
WINDOW_SECONDS = int(_DEFAULTS.window_seconds) if float(_DEFAULTS.window_seconds).is_integer() else _DEFAULTS.window_seconds
UNCERTAIN_AT = _DEFAULTS.uncertain_threshold
HIGH_AT = _DEFAULTS.high_threshold
SAMPLE_KIB = MAX_SAMPLE_BYTES // 1024
BLOCK_KIB = BLOCK_SIZE // 1024
CATEGORIES = DEGREES_OF_FREEDOM + 1

# Pages a learning link may open: navigation only, never an action (LC-OD-9).
LINK_TARGETS = frozenset({"overview", "alerts", "investigation", "simulation"})
POSES = ("welcome", "teaching", "guidance", "investigating", "encouragement", "experiment")

# --- fixed labels ------------------------------------------------------------------------
PAGE_SUBTITLE = "Discover. Understand. Stay safer."
HERO_EYEBROW = "LEARN WITH SENTRY"
HERO_TITLE = "Security starts with understanding."
HERO_BODY = ("Explore ransomware behaviour, learn why evidence matters and connect theory to "
             "controlled demonstrations.")
SENTRY_DISCLOSURE = ("Sentry is a predefined learning guide. Sentry does not analyse your files or give live "
                     "security advice.")
SENTRY_NAME = "Sentry, the learning guide"
SENTRY_TITLE = "Sentry's reminder"
POSE_DESCRIPTIONS = {
    "welcome": "Illustration: Sentry smiling and waving",
    "teaching": "Illustration: Sentry holding an open book",
    "guidance": "Illustration: Sentry holding a note",
    "investigating": "Illustration: Sentry holding a magnifying glass",
    "encouragement": "Illustration: Sentry smiling with closed eyes",
    "experiment": "Illustration: Sentry holding a laboratory flask",
}
GENERAL_REMINDER = ("Suspicious behaviour does not prove ransomware. Always consider the available evidence "
                    "and its limits.")
VERDICT_REMINDER = "A warning asks you to look closer. It is not a verdict."
ZIP_REMINDER = "A compressed ZIP can have high entropy without being malicious."
CHECK_TITLE = "Test your understanding"
CHECK_BODY = "Short knowledge checks with explanatory feedback."
CHECK_BUTTON = "Knowledge check"
QUIZ_TITLE = "Sentry's Knowledge Check"
BACK = "Back to learning modules"
EXPLORE = "Explore  →"
SOURCES_NOTE = ("Background sources from the project's research catalogue. They inform this lesson; none of "
                "them evaluated it.")
EXAMPLE_PILL = "EDUCATIONAL EXAMPLE · NOT RECORDED EVIDENCE"
EXAMPLE_NOTE = "Illustrative values. Not measured from any file and not linked to any stored record."
HISTORY_PILL = "HISTORICAL PROJECT RESEARCH · OFFLINE · NOT LIVE DETECTION"
# Module 03 detail parts. The LC-OD-16 "measures" sentence is a technical note (document 07).
TECHNICAL_NOTE = "technical note"
SHOWS_LABEL = "What it shows"
MEASURES_LABEL = "How CipherSentry measures it"
LIMITATION_LABEL = "Limitation"
OBSERVED_MARKER = "Where CipherSentry observes"
TAKEAWAY = "Takeaway"
OBJECTIVE = "Objective"


@dataclass(frozen=True)
class Source:
    number: int | None          # project research catalogue number; None for non-paper sources
    citation: str
    supports: str

    @property
    def text(self) -> str:
        prefix = f"Paper #{self.number} · " if self.number is not None else ""
        return f"{prefix}{self.citation}: {self.supports}"


@dataclass(frozen=True)
class Link:
    target: str
    text: str
    caption: str


@dataclass(frozen=True)
class Stage:
    title: str
    text: str
    perspective: str
    observed: bool = False
    label: str = ""             # short step label (handover lifecycle illustration); defaults to the title

    @property
    def short(self) -> str:
        return self.label or self.title


@dataclass(frozen=True)
class Indicator:
    key: str
    name: str
    badge: str
    shows: str
    measures: str               # LC-OD-16 explanatory sentence (technical note)
    limitation: str


@dataclass(frozen=True)
class BlockExample:
    before: tuple[float, ...]
    after: tuple[float, ...]
    bins: tuple[float, float]
    bin_note: str
    text: tuple[str, ...]
    # No comparison statuses (LC-OD-3 a): statuses are stored evidence, shown for real records only.


@dataclass(frozen=True)
class ChiExample:
    before_p: float
    after_p: float
    text: tuple[str, ...]


@dataclass(frozen=True)
class HistoricalRow:
    condition: str
    affected: int
    affected_total: int
    legitimate: int
    legitimate_total: int


@dataclass(frozen=True)
class Historical:
    title: str
    visible: tuple[str, ...]    # essential limitations, shown even while the details are collapsed
    provenance: str
    rows: tuple[HistoricalRow, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class Topic:
    key: str
    title: str
    paragraphs: tuple[str, ...]
    coverage: tuple[str, ...] = ()
    block_example: BlockExample | None = None
    chi_example: ChiExample | None = None
    historical: Historical | None = None


@dataclass(frozen=True)
class Module:
    number: int
    title: str
    level: str
    summary: str
    subtitle: str
    objective: str
    icon: str                   # bundled design icon name
    fallback_icon: str          # painted icon if the asset is unavailable
    pose: str
    sentry: str
    paragraphs: tuple[str, ...]
    takeaway: str
    links: tuple[Link, ...]
    sources: tuple[Source, ...]
    visual: tuple[tuple[str, str], ...] = ()
    stages: tuple[Stage, ...] = ()
    indicators: tuple[Indicator, ...] = ()
    topics: tuple[Topic, ...] = ()
    checklist: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    loop: tuple[str, ...] = ()
    loop_note: str = ""
    scenarios: tuple[tuple[str, str], ...] = ()
    after: tuple[str, ...] = field(default=())

    @property
    def eyebrow(self) -> str:
        return f"MODULE {self.number:02d}"


# --- links (navigation only; captions say what opens and that nothing starts) -------------
ALERTS_LINK = Link("alerts", "Open Security Alerts", "Opens the Security Alerts page. Nothing is acknowledged.")
OVERVIEW_LINK = Link("overview", "Open Overview",
                     "Opens the Overview page. Nothing starts or stops from here.")
INVESTIGATION_LINK = Link("investigation", "Open Investigation",
                          "Opens the Investigation page. To investigate a stored record, open it from File "
                          "Activity or Security Alerts.")
SIMULATION_LINK = Link("simulation", "Open Simulation Lab",
                       "Opens the Simulation Lab page. Nothing starts until you activate a scenario's start "
                       "button there.")
ZIP_LINK = Link("simulation", "Open Simulation Lab",
                "Opens the Simulation Lab page, where the ZIP creation scenario is listed. Nothing starts until "
                "you activate a scenario's start button there.")

# --- sources (project research catalogue; bibliographic checks remain for the report) -----
S10 = Source(10, "Albshaier et al. (2024)", "general background on ransomware detection research.")
S14 = Source(14, "Lemmou et al. (2021)",
             "general background on ransomware behaviour. It does not define one universal lifecycle.")
S1 = Source(1, "Zhang et al., Ranker (2024)", "background on behavioural monitoring.")
S11 = Source(11, "Irwansyah and Muliono (2026)",
             "combining indicator contributions into a weighted score. Their weights and timing are not "
             "CipherSentry's.")
S19 = Source(19, "Hitaj et al., Minerva (2025)",
             "explaining how individual features contribute. CipherSentry uses no machine-learning model.")
S16 = Source(16, "De Gaspari et al. (2022)", "limits and uncertainty of behavioural classifiers.")
S17 = Source(17, "Zhao et al., ERW-Radar (2025)", "fine-grained statistical evidence about file content.")
S23 = Source(23, "Davies, Macfarlane and Buchanan (2022)",
             "the Pearson chi-square method and the p > 0.01 criterion. CipherSentry adapts it to a bounded "
             "before-and-after comparison.")
S21 = Source(21, "Davies, Macfarlane and Buchanan, NapierOne (preprint)",
             "the mixed-format dataset used in the earlier offline project study.")
S22 = Source(22, "Continella et al., ShieldFS (2016)", "mitigation that depends on evidence.")
S5 = Source(5, "von der Assen et al., GuardFS (2025)", "mitigation can interfere with legitimate workloads.")
GENERAL = Source(None, "General defensive guidance",
                 "common defensive practice. CipherSentry's evaluation did not test it.")
PROJECT = Source(None, "CipherSentry project engineering",
                 "the existing lab controller, app-owned worker and three harmless scenarios.")

# --- Module 04 examples and historical research ------------------------------------------
_BEFORE = (4.30, 4.60, 5.10, 5.20, 5.40, 5.30, 6.00, 5.90, 5.60, 5.40, 5.70, 5.80, 5.40, 5.60, 5.20, 5.30)
BLOCK_EXAMPLE = BlockExample(
    before=_BEFORE,
    after=(7.95, 7.96, 7.94, 7.95) + _BEFORE[4:],
    bins=(5.5, 7.8),
    bin_note="Display bins only: below 5.5 / 5.5 to <7.8 / 7.8 and above",
    text=("Higher entropy appears in the first four sample blocks. Equal displayed entropy is not evidence of "
          "unchanged bytes.",
          "This example illustrates how sampled content measurements can be compared. These values are "
          "educational illustrations, not measurements from an actual file.",
          "Supplementary evidence only — no added risk points."),
)
CHI_EXAMPLE = ChiExample(
    before_p=0.001,
    after_p=0.42,
    text=("This illustrative transition indicates a change in statistical consistency with a uniform "
          "distribution. It is not evidence of encryption by itself.",
          "Policy A does not score chi-square. Policy D uses the experimental transition within the entropy "
          "family."),
)
UNIFORMITY_REJECTED = "Uniformity rejected"
UNIFORMITY_NOT_REJECTED = "Uniformity not rejected"
CHI_CRITERION = f"Criterion: p > {P_THRESHOLD:g} · minimum sample {MIN_SAMPLE_BYTES:,} bytes"


def uniformity_text(p_value: float) -> str:
    """The decision for an example p-value, from the code's own criterion (strict p > threshold)."""
    return UNIFORMITY_NOT_REJECTED if p_value > P_THRESHOLD else UNIFORMITY_REJECTED


# Verified against the primary project records (M3C final report; M3B Step 3A chi-square reanalysis,
# first 64 KiB scope); see the M7-C.2 implementation evidence package.
HISTORICAL = Historical(
    title="Historical project research (offline)",
    visible=("Recorded in an earlier offline study of one NapierOne cohort. Not live detection, real-world "
             "recall or overall detector accuracy.",
             "No independent holdout. An absolute threshold can flag legitimate high-entropy content; no "
             "single test determines cause."),
    provenance=("Earlier project study M3C, with the M3B chi-square reanalysis, of the NapierOne secondary "
                "DOCX and PDF cohort: 458 files and 258 transformation pairs. 58 pairs were changed by two "
                f"ransomware families and 200 were legitimate files encrypted with a password. Only the first "
                f"{SAMPLE_KIB} KiB of each file was analysed."),
    rows=(HistoricalRow("Shannon rise (frozen Policy A rule: after at least 7.0 and a rise of at least 1.0)",
                        0, 58, 6, 200),
          HistoricalRow("Absolute Shannon above 7.95", 58, 58, 80, 200),
          HistoricalRow("Chi-square transition, M3B reanalysis (before p at most 0.01, after p above 0.01)",
                        58, 58, 8, 200)),
    limitations=("These files had been examined before, and pairs from one source are not independent.",
                 "The legitimate pairs are password encryption only; no ZIP or other compressed formats were "
                 "included.",
                 "Every original file already rejected uniformity, so the added value of the transition over "
                 "an after-only test could not be established.",
                 "These counts are not combined with other cohorts, and no replacement threshold is proposed."),
)
HISTORY_HEADERS = ("Condition", "Affected pairs triggered", "Legitimate pairs triggered")

# --- the six modules ------------------------------------------------------------------------
_W = DEFAULT_WEIGHTS


def _points(key: str) -> str:
    return "Descriptive" if _W[key] == 0 else f"{_W[key]} max points"


MODULES: tuple[Module, ...] = (
    Module(
        1, "Ransomware Basics", "Beginner", "What ransomware is and why it matters.",
        "What ransomware is and why it matters.",
        "Distinguish ransomware impact from a suspicious observation.",
        "shield", "shield", "teaching", VERDICT_REMINDER,
        paragraphs=(
            "Ransomware is malicious software that can make files or systems inaccessible, often accompanied "
            "by demands for payment. Some incidents also involve data theft or other pressure.",
            "CipherSentry observes file behaviour in selected folders; it does not prove that malware is "
            "present, identify every ransomware family, or recover files. Unusual changes may deserve "
            "attention, but legitimate programs can cause similar patterns."),
        visual=(("file", "Readable document"), ("lock", "Inaccessible document (symbolic)")),
        takeaway="Suspicious behaviour is evidence, not proof.",
        links=(ALERTS_LINK,),
        sources=(S10, S14, S1),
    ),
    Module(
        2, "How Ransomware Works", "Beginner", "A typical lifecycle, from access to impact.",
        "typical lifecycle, not a universal sequence",
        "Understand where selected-folder monitoring fits in a typical lifecycle.",
        "repeat", "arrow", "teaching", GENERAL_REMINDER,
        paragraphs=("Not every incident follows these stages. Select a stage to read about it.",),
        stages=(
            Stage("Initial access", "An attacker or malicious software gains access.",
                  "Maintain updates and be cautious with unexpected messages."),
            Stage("Execution", "Malicious software begins running.",
                  "Use trusted security software and avoid untrusted programs."),
            Stage("File discovery", "The malicious software may identify data to affect.",
                  "Maintain separate, recoverable backups."),
            Stage("File changes and impact", "File-encrypting ransomware can make files inaccessible. CipherSentry "
                  "observes selected-folder behaviour associated with file changes; it does not detect every "
                  "stage of an incident.",
                  "Maintain recoverable backups and seek trusted incident-response assistance when suspicious "
                  "activity occurs.", observed=True, label="File changes"),
            Stage("Ransom demand", "Attackers may demand payment or threaten further harm.",
                  "Seek trusted incident-response assistance; paying does not mean files will be recovered."),
        ),
        takeaway="CipherSentry is a selected-folder behavioural prototype, not an end-to-end incident detector.",
        links=(OVERVIEW_LINK,),
        sources=(S10, S14),
    ),
    Module(
        3, "Recognising Suspicious Behaviour", "Core lesson", "Learn the four scoring families and process context.",
        "frozen maximum points, not measured contributions",
        "Explain the four positive scoring families and descriptive process context.",
        "activity", "activity", "teaching", GENERAL_REMINDER,
        paragraphs=("Select an indicator to see what it shows and its limitation.",),
        indicators=(
            Indicator("frequency", "Modification frequency", _points("frequency"),
                      "Repeated file changes within an evidence window may be suspicious; existing rules assess "
                      "activity frequency.",
                      "CipherSentry counts file-modification notifications and distinct modified paths per second "
                      "within the evidence window. Notifications are not exact write calls.",
                      "Bulk edits and updates may also be rapid."),
            Indicator("entropy", "Entropy changes", _points("entropy"),
                      "Byte-distribution measurements provide content-change evidence under the recorded rules. "
                      "Entropy describes the distribution of bytes in sampled data. Encrypted and compressed "
                      "content may both have high entropy. CipherSentry uses available content evidence according "
                      "to the recorded policy. Missing measurements are not zero.",
                      f"CipherSentry compares sampled before-and-after content, up to the first {SAMPLE_KIB} KiB, "
                      "when both samples are available. A missing sample is reported, never treated as zero.",
                      "Compression and legitimate encrypted data may be high-entropy."),
            Indicator("operations", "Repeated operations", _points("operations"),
                      "Recurring operations may provide corroborating evidence.",
                      "CipherSentry records which operations occur and which follow one another, for example a "
                      "modification followed by a rename. The order of observations is not proof of cause.",
                      "Ordinary automated editing can repeat operations."),
            Indicator("spread", "Directory spread", _points("spread"),
                      "Observations of modified files across distinct immediate parents supply support.",
                      "CipherSentry counts the distinct folders that directly contain modified files. Wide spread "
                      "can be legitimate, and activity in one folder can still reach High.",
                      "Backup and synchronisation can affect multiple directories."),
            Indicator("context", "Process context", _points("context"),
                      "Metadata and available attribution help interpret observations.",
                      "CipherSentry shows available process details such as a process ID and executable name. "
                      "Process context adds zero points in both frozen policies and is not attribution.",
                      "Names and candidate PIDs do not establish a verified malicious writer."),
        ),
        takeaway=(f"Four scoring indicators, plus process context, which is descriptive. These are maximum points, "
                  f"not observed contributions. Both frozen policies use {WINDOW_SECONDS} seconds; actual recorded "
                  f"points are shown in Investigation. High ≥{HIGH_AT}, Uncertain {UNCERTAIN_AT}–{HIGH_AT - 1}, "
                  f"Low <{UNCERTAIN_AT}; no assessment and Unscored are not Low. A score is not a probability."),
        links=(INVESTIGATION_LINK, ZIP_LINK),
        sources=(S11, S19, S14, S16),
    ),
    Module(
        4, "Understanding File Evidence", "Intermediate", "Explore entropy, chi-square and sample limits.",
        "Explore entropy, chi-square and sample limits.",
        "Interpret sampled content evidence without overclaiming.",
        "chart", "activity", "investigating", ZIP_REMINDER,
        paragraphs=("Select a topic. Each kind of evidence has its own scope and limits.",),
        topics=(
            Topic("shannon", "Shannon entropy", (
                "Shannon entropy is a measure of byte-distribution uncertainty, from 0 to 8 bits per byte.",
                "Compare the recorded before and after values only when both are available. High values are not "
                "proof of encryption: ordinary compression or legitimate encryption may look similar.",
                f"The folder monitor samples up to the first {SAMPLE_KIB} KiB of a file. This is not whole-file "
                "verification."),
                coverage=("Whole file (not read in full)", f"First {SAMPLE_KIB} KiB", f"{BLOCK_KIB} KiB blocks",
                          f"First {WINDOW_BYTES // 1024} KiB")),
            Topic("blocks", "Block entropy", (
                f"The existing sample may be divided into {BLOCK_KIB} KiB blocks, up to {MAX_BLOCKS}.",
                "Equal entropy does not establish unchanged content. Missing samples and partial coverage are "
                "shown explicitly.",
                "Block entropy is supplementary evidence and is never scored."),
                block_example=BLOCK_EXAMPLE),
            Topic("header", "Header evidence", (
                f"Header evidence inspects labels of signatures observed in the first {WINDOW_BYTES:,} bytes of "
                "sampled content.",
                "A ZIP signature is not complete ZIP or Office validation. An unrecognised signature is not "
                "evidence of encryption. Missing evidence differs from no recognised signature.",
                "Header evidence is supplementary and never scored.")),
            Topic("chi", "Pearson chi-square", (
                f"Pearson chi-square tests goodness of fit to a uniform distribution over {CATEGORIES} byte "
                f"values, with {DEGREES_OF_FREEDOM} degrees of freedom.",
                f"An upper-tail p above {P_THRESHOLD:g} means uniformity is not rejected at 1% significance. It "
                "is not proof of uniformity or encryption.",
                f"A minimum of {MIN_SAMPLE_BYTES:,} bytes is a project guardrail. A missing or too-short sample "
                "is not zero.",
                "Policy D reads the before-to-after transition only within the entropy family. Policy A does not "
                "score chi-square."),
                chi_example=CHI_EXAMPLE, historical=HISTORICAL),
        ),
        takeaway="Multiple signals and limitations matter.",
        links=(INVESTIGATION_LINK, ZIP_LINK),
        sources=(S23, S21, S17),
    ),
    Module(
        5, "Stay Safer", "Beginner", "Backups, updates and trusted assistance.",
        "Backups, updates and trusted assistance.",
        "Know reasonable defensive practices and limitations of the prototype.",
        "check", "check", "teaching", GENERAL_REMINDER,
        paragraphs=(),
        checklist=("Maintain separate recoverable backups.",
                   "Use supported software and updates.",
                   "Be cautious with unexpected attachments.",
                   "Use trusted security tools.",
                   "Follow your organisation's incident response guidance.",
                   "If suspicious activity occurs, review evidence and seek trusted technical support."),
        limits=("Do not assume that marking an alert as reviewed resolves an incident.",
                "If an active compromise is suspected, follow your organisation's isolation and incident-handling "
                "procedures.",
                "Do not rely on this prototype as the sole security product.",
                "CipherSentry cannot restore files.",
                "Automatic suspension is only a controlled owned-worker demonstration, not arbitrary process "
                "control."),
        takeaway="Monitoring is one piece of defence.",
        links=(ALERTS_LINK,),
        sources=(S5, S22, GENERAL),
    ),
    Module(
        6, "Learn by Simulation", "Practical", "Connect theory with controlled experiments.",
        "Connect theory with controlled experiments.",
        "Compare legitimate and suspicious workloads using actual generated-file results.",
        "simulation_lab", "flask", "experiment", VERDICT_REMINDER,
        paragraphs=(),
        loop=("Learn", "Predict", "Observe", "Investigate", "Reflect"),
        loop_note="You choose and start a scenario yourself in the Simulation Lab.",
        scenarios=(("Suspicious scenario", "Harmless generated-fixture activity, not real encryption."),
                   ("Benign scenario", "Updates generated text."),
                   ("Benign ZIP creation", "Creates legitimate archives with originals retained.")),
        after=("All scenarios are controlled by the existing app-owned worker.",
               "Compare peak score, evidence and response, not malware detection accuracy. No guarantees of a "
               "given result.",
               "Policy D assessment remains alert-only; no supplementary chi-square measurements from the lab "
               "worker. Temporary suspension interrupts the controlled workload only."),
        takeaway="Simulation compares controlled, harmless workloads. It does not measure real-world detection.",
        links=(SIMULATION_LINK,),
        sources=(PROJECT, S11, S21, S23, S22),
    ),
)

# --- knowledge check -----------------------------------------------------------------------


@dataclass(frozen=True)
class Question:
    text: str
    options: tuple[str, str, str]
    correct: int                # index into options
    explanation: str

    @property
    def correct_letter(self) -> str:
        return "ABC"[self.correct]


QUESTIONS: tuple[Question, ...] = (
    Question("A program modifies many files quickly. Does this confirm ransomware?",
             ("Yes.", "No, legitimate software can behave similarly.", "Only if the computer is slow."), 1,
             "Rapid modification is a behavioural indicator. Supporting evidence matters."),
    Question("A compressed ZIP has high entropy. What can we conclude?",
             ("It contains ransomware.", "High entropy is measured, but the cause is not established.",
              "Automatically suspend the creator."), 1,
             "Legitimate compressed or encrypted files can have high entropy. More evidence is needed."),
    Question("A score of 90/100 means:",
             ("90% infection probability.", "Exactly 90 affected files.",
              "90 rule-based points in the associated assessment."), 2,
             "The score is not a calibrated probability or a file count."),
    Question("An ETW record has two candidate PIDs. Is the writer verified?",
             ("No, both remain unverified candidates.", "Both must be malware.", "Highest PID is responsible."), 0,
             "Candidate association is audit-only. It does not verify the writer or authorise any response."),
    Question("Can ordinary folder monitoring automatically suspend arbitrary processes?",
             ("Yes, when High.",
              "No. Automatic suspension is restricted to eligible, verified lab workers and still needs separate "
              "safety checks.",
              "Yes, under Policy D."), 1,
             "Ordinary monitoring and Policy D assessments remain alert-only. Manual controls for a verified lab "
             "worker are separate."),
)
CHECK_ANSWER = "Check answer"
NEXT_QUESTION = "Next question"
SEE_RESULT = "See result"
START_AGAIN = "Start again"
SELECT_FIRST = "Select an answer first"
YOUR_ANSWER = "Your answer"
CORRECT_ANSWER = "Correct answer"
CORRECT = "Correct."
RESULT_TITLE = "Knowledge check result"
RESULT_DISCLAIMER = ("This is a learning activity, not a measure of security awareness. Your answers are not "
                     "saved.")


def incorrect_text(question: Question) -> str:
    return f"Not quite. The correct answer is {question.correct_letter}."


def question_heading(index: int) -> str:
    return f"QUESTION {index + 1} OF {len(QUESTIONS)}"


def result_text(correct: int) -> str:
    return (f"You answered {correct} of {len(QUESTIONS)} questions correctly in this session. "
            f"{RESULT_DISCLAIMER}")


# Pose for each learning context (document 04 of the preparation package; LC-OD-7).
QUIZ_POSES = {"unchecked": "teaching", "correct": "encouragement", "incorrect": "guidance",
              "result": "encouragement"}
HOME_POSE = "welcome"


def fixed_texts() -> list[str]:
    """Every fixed sentence and label shown by the Learning Centre (for vocabulary tests)."""
    texts = [PAGE_SUBTITLE, HERO_EYEBROW, HERO_TITLE, HERO_BODY, SENTRY_DISCLOSURE, SENTRY_NAME, SENTRY_TITLE,
             GENERAL_REMINDER, VERDICT_REMINDER, ZIP_REMINDER, CHECK_TITLE, CHECK_BODY, CHECK_BUTTON, QUIZ_TITLE,
             BACK, EXPLORE, SOURCES_NOTE, EXAMPLE_PILL, EXAMPLE_NOTE, HISTORY_PILL, OBSERVED_MARKER, TAKEAWAY,
             SHOWS_LABEL, MEASURES_LABEL, LIMITATION_LABEL, TECHNICAL_NOTE,
             OBJECTIVE, UNIFORMITY_REJECTED, UNIFORMITY_NOT_REJECTED, CHI_CRITERION, CHECK_ANSWER, NEXT_QUESTION,
             SEE_RESULT, START_AGAIN, SELECT_FIRST, YOUR_ANSWER, CORRECT_ANSWER, CORRECT, RESULT_TITLE,
             RESULT_DISCLAIMER, *POSE_DESCRIPTIONS.values(), *HISTORY_HEADERS]
    for module in MODULES:
        texts += [module.title, module.level, module.summary, module.subtitle, module.objective, module.sentry,
                  module.takeaway, module.loop_note, *module.paragraphs, *module.checklist, *module.limits,
                  *module.loop, *module.after]
        texts += [caption for _icon, caption in module.visual]
        texts += [part for title, text in module.scenarios for part in (title, text)]
        texts += [part for link in module.links for part in (link.text, link.caption)]
        texts += [source.text for source in module.sources]
        texts += [part for stage in module.stages for part in (stage.title, stage.short, stage.text,
                                                                 stage.perspective)]
        texts += [part for item in module.indicators
                  for part in (item.name, item.badge, item.shows, item.measures, item.limitation)]
        for topic in module.topics:
            texts += [topic.title, *topic.paragraphs, *topic.coverage]
            if topic.block_example:
                texts += [*topic.block_example.text, topic.block_example.bin_note]
            if topic.chi_example:
                texts += list(topic.chi_example.text)
            if topic.historical:
                history = topic.historical
                texts += [history.title, *history.visible, history.provenance, *history.limitations,
                          *(row.condition for row in history.rows)]
    for question in QUESTIONS:
        texts += [question.text, *question.options, question.explanation, incorrect_text(question)]
    return [text for text in texts if text]


def _validate() -> None:
    if len(MODULES) != 6 or [m.number for m in MODULES] != list(range(1, 7)):
        raise RuntimeError("The Learning Centre has exactly six modules, numbered 01 to 06")
    if len(QUESTIONS) != 5 or any(len(q.options) != 3 or not 0 <= q.correct < 3 for q in QUESTIONS):
        raise RuntimeError("The knowledge check has exactly five three-option questions")
    for module in MODULES:
        if module.pose not in POSES or any(link.target not in LINK_TARGETS for link in module.links):
            raise RuntimeError(f"Module {module.number} has an invalid pose or link target")
    if set(QUIZ_POSES.values()) - set(POSES) or HOME_POSE not in POSES:
        raise RuntimeError("Unknown Sentry pose")


_validate()
