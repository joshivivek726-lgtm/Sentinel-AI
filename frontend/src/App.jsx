import { useEffect, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import './App.css'


const API_URL = 'http://127.0.0.1:8001'

function App() {
  const [activeSection, setActiveSection] = useState('overview')

  const [securityData, setSecurityData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [investigations, setInvestigations] = useState([])
  const [investigationLoading, setInvestigationLoading] = useState(true)
  const [investigationError, setInvestigationError] = useState('')
  const [selectedInvestigation, setSelectedInvestigation] = useState(null)
  const [editStatus, setEditStatus] = useState('')
  const [newNote, setNewNote] = useState('')
  const [savingInvestigation, setSavingInvestigation] = useState(false)
  const [investigationSaveMessage, setInvestigationSaveMessage] = useState('')
  const [error, setError] = useState('')
  const [apiStatus, setApiStatus] = useState('checking')
  const totalEvents = securityData?.total_events ?? '—'
  const totalInvestigations = investigations.length

  const openInvestigations = investigations.filter(
  (item) => item.status === 'OPEN'
).length
  const threatCounts = investigations.reduce(
  (counts, record) => {
    const level = String(
      record.threat_intelligence?.threat_level || ''
    ).toUpperCase()

    if (level === 'HIGH') counts.HIGH += 1
    if (level === 'MEDIUM') counts.MEDIUM += 1
    if (level === 'LOW') counts.LOW += 1

    return counts
  },
  { HIGH: 0, MEDIUM: 0, LOW: 0 }
)

const totalThreatRecords =
  threatCounts.HIGH + threatCounts.MEDIUM + threatCounts.LOW

const inProgressInvestigations = investigations.filter(
  (item) => item.status === 'IN_PROGRESS'
).length

const closedInvestigations = investigations.filter(
  (item) => item.status === 'CLOSED'
).length
  // AI Assistant state
const [question, setQuestion] = useState('')
const [aiAnswer, setAiAnswer] = useState(null)
const [aiSources, setAiSources] = useState([])
const [aiLoading, setAiLoading] = useState(false)
const [aiError, setAiError] = useState('')

const highRiskSources =
  securityData?.failed_login_sources?.filter(
    (item) => item.risk === 'HIGH'
  ).length ?? '—'

const failedLogins =
  securityData?.failed_login_sources?.reduce(
    (total, item) => total + item.failed_attempts,
    0
  ) ?? '—'


async function handleAskQuestion(event) {
  event.preventDefault()

  const trimmedQuestion = question.trim()

  if (!trimmedQuestion) {
    setAiError('Please enter a cybersecurity question.')
    return
  }

  setAiLoading(true)
  setAiError('')
  setAiAnswer(null)
  setAiSources([])

  try {
    const response = await fetch(`${API_URL}/ask`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        accept: 'application/json'
      },
      body: JSON.stringify({
        question: trimmedQuestion
      })
    })

    const data = await response.json()

    if (!response.ok) {
      throw new Error(
        data.detail || 'Unable to generate an AI response.'
      )
    }

    if (!data.success) {
      throw new Error(
        data.message || 'No relevant information was found.'
      )
    }

    setAiAnswer(data.answer)
    setAiSources(data.sources || [])

  } catch (err) {
    setAiError(err.message || 'Unable to connect to Sentinel AI.')
  } finally {
    setAiLoading(false)
  }
}

async function handleUpdateInvestigation() {
  if (!selectedInvestigation) return

  const payload = {}

  if (editStatus) {
    payload.status = editStatus
  }

  if (newNote.trim()) {
    payload.notes = newNote.trim()
  }

  if (Object.keys(payload).length === 0) {
    setInvestigationSaveMessage(
      'Please select a status or enter a note.'
    )
    return
  }

  setSavingInvestigation(true)
  setInvestigationSaveMessage('')

  try {
    const response = await fetch(
      `${API_URL}/investigations/${selectedInvestigation.investigation_id}`,
      {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
      }
    )

    const data = await response.json()

    if (!response.ok) {
      throw new Error(
        data.detail || 'Unable to update investigation.'
      )
    }

    const updatedRecord = data.investigation

    setInvestigations((previous) =>
      previous.map((record) =>
        record.investigation_id === updatedRecord.investigation_id
          ? updatedRecord
          : record
      )
    )

    setSelectedInvestigation(updatedRecord)
    setEditStatus('')
    setNewNote('')

    setInvestigationSaveMessage(
      'Investigation updated successfully.'
    )
  } catch (error) {
    setInvestigationSaveMessage(error.message)
  } finally {
    setSavingInvestigation(false)
  }
}

  // Fetch security analysis data
  async function fetchSecurityData() {
    try {
      const response = await fetch(`${API_URL}/analyze-logs`)

      if (!response.ok) {
        throw new Error('Unable to load security analysis.')
      }

      const data = await response.json()

      if (!data.success) {
        throw new Error('Security analysis was unsuccessful.')
      }

      setSecurityData(data)
      setError('')
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  // Initial fetch and automatic refresh every 30 seconds
  useEffect(() => {
    fetchSecurityData()

    const intervalId = setInterval(fetchSecurityData, 30000)

    return () => clearInterval(intervalId)
  }, [])

    // API health check
  useEffect(() => {
    async function checkApiHealth() {
      try {
        const response = await fetch(`${API_URL}/health`)

        if (!response.ok) {
          throw new Error('API unavailable')
        }

        const data = await response.json()

        setApiStatus(
          data.status === 'healthy' ? 'healthy' : 'unavailable'
        )
      } catch {
        setApiStatus('unavailable')
      }
    }

    checkApiHealth()

    const intervalId = setInterval(checkApiHealth, 30000)

    return () => clearInterval(intervalId)
  }, [])

  // Fetch saved security investigations
  useEffect(() => {
    let isMounted = true

    async function fetchInvestigations() {
      try {
        const response = await fetch(`${API_URL}/investigations`)

        if (!response.ok) {
          throw new Error('Unable to load investigations.')
        }

        const data = await response.json()

        if (!data.success) {
          throw new Error('Investigation retrieval failed.')
        }

        if (isMounted) {
          setInvestigations(data.investigations || [])
          setInvestigationError('')
        }
      } catch (err) {
        if (isMounted) {
          setInvestigationError(err.message)
        }
      } finally {
        if (isMounted) {
          setInvestigationLoading(false)
        }
      }
    }

    fetchInvestigations()

    return () => {
      isMounted = false
    }
  }, [])
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>SENTINEL<span>AI</span></h2>
            <p>SECURITY PLATFORM</p>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav className="navigation">
          <a className={`nav-item ${activeSection === 'overview' ? 'active' : ''}`} href="#overview" onClick={() => setActiveSection("overview")}>
            <span>◈</span> Overview
          </a>
          <a className={`nav-item ${activeSection === 'assistant' ? 'active' : ''}`} href="#assistant" onClick={() => setActiveSection("assistant")}>
            <span>✧</span> AI Assistant
          </a>
          <a className={`nav-item ${activeSection === 'investigations' ? 'active' : ''}`} href="#investigations" onClick={() => setActiveSection("investigations")}>
            <span>◫</span> Security Investigations
          </a>
          <a className={`nav-item ${activeSection === 'testing' ? 'active' : ''}`} href="#testing" onClick={() => setActiveSection("testing")}>
            <span>⌘</span> Security Testing Center
          </a>

          <a className={`nav-item ${activeSection === 'activity' ? 'active' : ''}`} href="#activity" onClick={() => setActiveSection("activity")}>
            <span>◷</span> Recent Security Activity
          </a>

          <a className={`nav-item ${activeSection === 'services' ? 'active' : ''}`} href="#services" onClick={() => setActiveSection("services")}>
            <span>⚙</span> Platform Services
          </a>

</nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot"></span>
            <div>
              <strong>System Operational</strong>
              <p>All core services running</p>
            </div>
          </div>
          <div className="profile">
            <div className="avatar">SA</div>
            <div>
              <strong>Security Analyst</strong>
              <p>Administrator</p>
            </div>
          </div>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div>
            <p className="breadcrumb">Workspace / Overview</p>
            <h1>Security Overview</h1>
          </div>
          <div className="topbar-right">
            <span className="environment">● LOCAL ENVIRONMENT</span>
            <div className="notification">♧</div>
          </div>
        </header>

        <section className="welcome">
          <div>
            <p className="eyebrow">SENTINEL INTELLIGENCE</p>
            <h2>Your security command center.</h2>
            <p>Monitor activity, investigate threats, and interact with your AI security assistant.</p>
          </div>
          <div className="welcome-symbol">⬡</div>
        </section>

        <section className="section-heading">
          <div>
            <h2>Security Metrics</h2>
            <p>Current overview of your security environment</p>
          </div>
          <span className="updated">LOCAL PROJECT DATA</span>
        </section>

        <section className="metrics-grid">
          <article className="metric-card">
            <div className="metric-top">
              <span>Total Events</span>
              <span className="metric-icon">▤</span>
            </div>
            <h3>{loading ? '...' : error ? '—' : totalEvents}</h3>
            <p>Events in sample log</p>
          </article>

          <article className="metric-card">
            <div className="metric-top">
              <span>High Risk Sources</span>
              <span className="metric-icon red">⌁</span>
            </div>
            <h3>{loading ? '...' : error ? '—' : highRiskSources}</h3>
            <p className="risk-text">Requires investigation</p>
          </article>

          <article className="metric-card">
            <div className="metric-top">
              <span>Failed Logins</span>
              <span className="metric-icon orange">⊘</span>
            </div>
            <h3>{loading ? '...' : error ? '—' : failedLogins}</h3>
            <p>Across sample events</p>
          </article>

          <article className="metric-card">
            <div className="metric-top">
              <span>System Status</span>
              <span className="metric-icon green">✓</span>
            </div>
           <h3 className="operational">
  {apiStatus === 'checking'
    ? 'Checking...'
    : apiStatus === 'healthy'
      ? 'Healthy'
      : 'Unavailable'}
</h3>

<p>
  {apiStatus === 'healthy'
    ? 'API health check passed'
    : apiStatus === 'checking'
      ? 'Checking API connection'
      : 'API connection failed'}
</p>
          </article>
        </section>


        <section className="section-heading">
  <div>
    <h2>Investigation Overview</h2>
    <p>Track the status of your security investigations</p>
  </div>
  <span className="updated">LIVE RECORD COUNTS</span>
</section>

<section className="metrics-grid investigation-metrics">
  <article className="metric-card">
    <div className="metric-top">
      <span>Total Investigations</span>
      <span className="metric-icon">▤</span>
    </div>
    <h3>{investigationLoading ? '...' : totalInvestigations}</h3>
    <p>All recorded investigations</p>
  </article>

  <article className="metric-card">
    <div className="metric-top">
      <span>Open</span>
      <span className="metric-icon red">!</span>
    </div>
    <h3>{investigationLoading ? '...' : openInvestigations}</h3>
    <p>Awaiting investigation</p>
  </article>

  <article className="metric-card">
    <div className="metric-top">
      <span>In Progress</span>
      <span className="metric-icon orange">◷</span>
    </div>
    <h3>{investigationLoading ? '...' : inProgressInvestigations}</h3>
    <p>Currently being reviewed</p>
  </article>

  <article className="metric-card">
    <div className="metric-top">
      <span>Closed</span>
      <span className="metric-icon green">✓</span>
    </div>
    <h3>{investigationLoading ? '...' : closedInvestigations}</h3>
    <p>Completed investigations</p>
  </article>
   </section>

<section className="panel threat-distribution">
  <div className="panel-heading">
    <div>
      <h2>Threat Intelligence Distribution</h2>
      <p>Breakdown of investigated threats by severity level.</p>
    </div>
    <span className="updated">INVESTIGATION DATA</span>
  </div>

  {investigationLoading ? (
    <p>Loading threat intelligence...</p>
  ) : totalThreatRecords === 0 ? (
    <p>No threat intelligence records available yet.</p>
  ) : (
    <div className="threat-chart">
      {[
        { level: 'HIGH', color: 'red', count: threatCounts.HIGH },
        { level: 'MEDIUM', color: 'orange', count: threatCounts.MEDIUM },
        { level: 'LOW', color: 'green', count: threatCounts.LOW },
      ].map((item) => {
        const percentage = Math.round(
          (item.count / totalThreatRecords) * 100
        )

        return (
          <div className="threat-row" key={item.level}>
            <div className="threat-label">
              <span>{item.level}</span>
              <strong>{item.count}</strong>
            </div>

            <div className="threat-bar-background">
              <div
                className={`threat-bar ${item.color}`}
                style={{ width: `${percentage}%` }}
              />
            </div>

            <span className="threat-percentage">{percentage}%</span>
          </div>
        )
      })}
    </div>
  )}
</section>

<section className="section-heading" id="assistant">
  <div>
    <h2>Sentinel AI Assistant</h2>
    <p>Ask questions about cybersecurity and investigate security incidents.</p>
  </div>
  <span className="updated">POWERED BY LOCAL RAG + OLLAMA</span>
</section>

<section className="panel ai-panel">
  <form onSubmit={handleAskQuestion}>
    <label htmlFor="ai-question">
      Your cybersecurity question
    </label>

    <textarea
      id="ai-question"
      value={question}
      onChange={(event) => setQuestion(event.target.value)}
      placeholder="Example: What should I do after detecting repeated failed login attempts?"
      rows={4}
      maxLength={1000}
      disabled={aiLoading}
    />

    <div className="ai-form-footer">
      <span>{question.length}/1000 characters</span>

      <button
        type="submit"
        disabled={aiLoading || question.trim().length < 3}
      >
        {aiLoading ? 'Analyzing...' : '✧ Ask Sentinel AI'}
      </button>
    </div>
  </form>

  {aiLoading && (
    <div className="ai-loading">
      Sentinel AI is analyzing your question and retrieving relevant knowledge...
    </div>
  )}

  {aiError && (
    <div className="ai-error">
      {aiError}
    </div>
  )}

  {aiAnswer && (
    <div className="ai-response">
      <h3>✧ AI Generated Response</h3>
      <div className="ai-answer-content">
  <ReactMarkdown>{aiAnswer}</ReactMarkdown>
</div>

      <div className="ai-sources">
        <h4>Retrieved Sources</h4>

        {aiSources.map((source, index) => (
          <div className="ai-source-item" key={`${source.source}-${index}`}>
            <strong>{source.source}</strong>
            <span>
              Chunk: {source.chunk_index ?? 'N/A'} ·
              Distance: {source.distance ?? 'N/A'}
            </span>
          </div>
        ))}
      </div>
    </div>
  )}
</section>
        <section className="section-heading" id="investigations">
  <div>
    <h2>Security Investigations</h2>
    <p>Saved investigation records and threat intelligence findings.</p>
  </div>
  <span className="updated">
    {investigations.length} RECORDS
  </span>
</section>

<section className="panel investigations-panel">
  {investigationLoading && (
    <p>Loading investigation records...</p>
  )}

  {investigationError && (
    <div className="ai-error">{investigationError}</div>
  )}

  {!investigationLoading &&
    !investigationError &&
    investigations.length === 0 && (
      <p>No investigation records found.</p>
    )}

  {investigations.map((record) => {
    const threat = record.threat_intelligence

    return (
      <article
  className={`investigation-item ${
    selectedInvestigation?.investigation_id === record.investigation_id
      ? 'investigation-selected'
      : ''
  }`}
    key={record.investigation_id}
    onClick={() => setSelectedInvestigation(record)}
    role="button"
    tabIndex={0}
    onKeyDown={(event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      setSelectedInvestigation(record)
    }
  }}
>
        <div>
          <h3>{record.investigation_id}</h3>
          <p>
            Status:{' '}
          <span
            className={`status-badge status-${String(
              record.status || 'unknown'
            ).toLowerCase().replace(/_/g, '-')}`}
           >
             {record.status || 'UNKNOWN'}
           </span>
          </p>
          <p>Created: {record.created_at}</p>
        </div>

        <div>
          <strong>Threat Intelligence</strong>

          {threat ? (
            <>
              <p>IP Address: {threat.ip_address}</p>
              <p>
                Threat Level:{' '}
                <span
                  className={`threat-badge threat-${String(
                    threat.threat_level || 'unknown'
                 ).toLowerCase()}`}
                >
                 {threat.threat_level || 'UNKNOWN'}
               </span>
             </p>
              <p>
                Confidence Score: {threat.abuse_confidence_score ?? 'N/A'}
              </p>
              <p>Provider: {threat.source}</p>
              <p>Lookup: {threat.lookup_timestamp ?? 'N/A'}</p>
            </>
          ) : (
            <p>No threat intelligence data available.</p>
          )}
        </div>

        <div>
          <strong>Evidence Integrity</strong>
          <p>Algorithm: {record.evidence?.hash_algorithm}</p>
          <p>SHA-256: {record.evidence?.sha256}</p>
        </div>
      </article>
    )
  })}
</section>
         {selectedInvestigation && (
  <section className="panel investigation-details">
    <div className="panel-heading">
      <div>
        <h2>Investigation Details</h2>
        <p>Complete investigation record</p>
      </div>

      <button
        className="details-close"
        onClick={() => setSelectedInvestigation(null)}
      >
        Close
      </button>
    </div>

    <div className="details-grid">
      <div>
        <strong>Investigation ID</strong>
        <p>{selectedInvestigation.investigation_id}</p>
      </div>

      <div>
        <strong>Status</strong>
        <p>{selectedInvestigation.status || 'UNKNOWN'}</p>
      </div>

      <div>
        <strong>Created At</strong>
        <p>{selectedInvestigation.created_at || 'N/A'}</p>
      </div>

      <div>
        <strong>IP Address</strong>
        <p>
          {selectedInvestigation.threat_intelligence?.ip_address || 'N/A'}
        </p>
      </div>

      <div>
        <strong>Threat Level</strong>
        <p>
          {selectedInvestigation.threat_intelligence?.threat_level || 'N/A'}
        </p>
      </div>

      <div>
        <strong>Abuse Confidence Score</strong>
        <p>
          {selectedInvestigation.threat_intelligence?.abuse_confidence_score ?? 'N/A'}
        </p>
      </div>

      <div>
        <strong>Threat Intelligence Provider</strong>
        <p>
          {selectedInvestigation.threat_intelligence?.source || 'N/A'}
        </p>
      </div>

      <div>
        <strong>Evidence Filename</strong>
        <p>{selectedInvestigation.evidence?.filename || 'N/A'}</p>
      </div>

      <div>
        <strong>Hash Algorithm</strong>
        <p>{selectedInvestigation.evidence?.hash_algorithm || 'N/A'}</p>
      </div>

      <div className="details-hash">
        <strong>Evidence SHA-256</strong>
        <p>{selectedInvestigation.evidence?.sha256 || 'N/A'}</p>
      </div>
      <div className="details-notes">
  <strong>Analyst Notes History</strong>

  {selectedInvestigation.notes?.length > 0 ? (
    selectedInvestigation.notes.map((note, index) => (
      <article className="note-item" key={index}>
        <p>{note.content}</p>
        <span>
          Added: {new Date(note.created_at).toLocaleString()}
        </span>
      </article>
    ))
  ) : (
    <p>No analyst notes have been added yet.</p>
  )}
</div>
    </div>
  </section>
)}
       <div className="details-edit">
  <strong>Update Investigation Status</strong>

  <select
    value={editStatus}
    onChange={(event) => {
      setEditStatus(event.target.value)
      setInvestigationSaveMessage('')
    }}
  >
    <option value="">Keep current status</option>
    <option value="OPEN">OPEN</option>
    <option value="IN_PROGRESS">IN PROGRESS</option>
    <option value="CLOSED">CLOSED</option>
  </select>
</div>

<div className="details-edit">
  <strong>Add Analyst Note</strong>

  <textarea
    value={newNote}
    onChange={(event) => {
      setNewNote(event.target.value)
      setInvestigationSaveMessage('')
    }}
    placeholder="Enter investigation observations..."
    maxLength={5000}
    rows={4}
  />

  <p>{newNote.length}/5000 characters</p>
</div>

<div className="details-edit details-actions">
  <button
    className="save-investigation"
    onClick={handleUpdateInvestigation}
    disabled={savingInvestigation}
  >
    {savingInvestigation ? 'Saving...' : 'Save Changes'}
  </button>

  {investigationSaveMessage && (
    <p className="save-message">
      {investigationSaveMessage}
    </p>
  )}
</div>

        <section className="section-heading" id="testing">
          <div>
            <p className="eyebrow">SECURITY VALIDATION</p>
            <h2>Security Testing Center</h2>
            <p>
              Review authentication log analysis, MFA findings,
              and data validation results.
            </p>
          </div>

          <button
            className="save-investigation"
            onClick={fetchSecurityData}
            disabled={loading}
          >
            {loading ? 'Refreshing...' : 'Refresh Results'}
          </button>
        </section>

        <section className="panel security-testing-panel">
          {error && (
            <div className="ai-error">{error}</div>
          )}

          {loading && !securityData ? (
            <p>Loading security validation results...</p>
          ) : securityData ? (
            <>
              <div className="metrics-grid validation-metrics">
                <article className="metric-card">
                  <p>Total Events Analyzed</p>
                  <h3>{securityData.total_events}</h3>
                </article>

                <article className="metric-card">
                  <p>Failed MFA Attempts</p>
                  <h3>{securityData.total_mfa_failed}</h3>
                </article>

                <article className="metric-card">
                  <p>Successful MFA Attempts</p>
                  <h3>{securityData.total_mfa_successful}</h3>
                </article>

                <article className="metric-card">
                  <p>Invalid JSON Lines</p>
                  <h3>{securityData.invalid_json_lines}</h3>
                </article>
              </div>

              <h3>Failed Login Source Analysis</h3>

              {securityData.failed_login_sources?.length ? (
                securityData.failed_login_sources.map((item) => (
                  <div className="activity-item" key={item.source_ip}>
                    <div className="activity-details">
                      <strong>{item.source_ip}</strong>
                      <p>{item.failed_attempts} failed attempts</p>
                    </div>
                    <span className={`severity ${
                      item.risk === 'HIGH' ? 'high' : 'low'
                    }`}>
                      {item.risk}
                    </span>
                  </div>
                ))
              ) : (
                <p>No failed login sources found.</p>
              )}

              <h3>MFA Validation Findings</h3>

              {securityData.mfa_findings?.length ? (
                securityData.mfa_findings.map((item, index) => (
                  <div className="activity-item" key={`${item.username}-${item.source_ip}-${index}`}>
                    <div className="activity-details">
                      <strong>{item.username} — {item.source_ip}</strong>
                      <p>
                        Failed: {item.failed_attempts} |
                        Successful: {item.successful_attempts}
                      </p>
                    </div>
                    <span className={`severity ${
                      item.risk === 'HIGH' ? 'high' : 'low'
                    }`}>
                      {item.risk}
                    </span>
                  </div>
                ))
              ) : (
                <p>No MFA findings found.</p>
              )}

              <h3>Log Data Quality Checks</h3>

              <div className="service-row">
                <span>Invalid records</span>
                <strong>{securityData.invalid_records}</strong>
              </div>

              <div className="service-row">
                <span>Missing source IP</span>
                <strong>{securityData.missing_source_ip}</strong>
              </div>
            </>
          ) : (
            <p>No security validation results available.</p>
          )}
        </section>

        <section className="content-grid">
          <article className="panel activity-panel" id="activity">
            <div className="panel-heading">
              <div>
                <h2>Recent Security Activity</h2>
                <p>Events from the sample authentication log</p>
              </div>
              <span className="live-label">● SAMPLE DATA</span>
            </div>

            {securityData?.failed_login_sources?.map((item) => (
             <div
  className={`activity-item ${
    item.risk === 'HIGH' ? 'high-risk-activity' : ''
  }`}
  key={item.source_ip}
  >
    <span
      className={`activity-indicator ${
        item.risk === 'HIGH' ? 'danger' : 'warning'
      }`}
    ></span>

    <div className="activity-details">
      <strong>
        {item.failed_attempts} failed login attempts detected
      </strong>
      <p>Source IP: {item.source_ip}</p>
    </div>

    <span
      className={`severity ${
        item.risk === 'HIGH' ? 'high' : 'low'
      }`}
    >
      {item.risk}
    </span>
  </div>
))}

            <div className="activity-item">
              <span className="activity-indicator success"></span>
              <div className="activity-details">
                <strong>Security log analysis completed</strong>
                <p>Local authentication dataset</p>
              </div>
              <span className="severity info">INFO</span>
            </div>
          </article>

          <article className="panel system-panel" id="services">
            <div className="panel-heading">
              <div>
                <h2>Platform Services</h2>
                <p>Local development environment</p>
              </div>
            </div>

            <div className="service-row">
              <span>FastAPI Backend</span>
              <span
             className={`service-state ${
             apiStatus === 'healthy' ? '' : 'neutral'
             }`}
  >
             ● {apiStatus === 'checking'
             ? 'Checking'
             : apiStatus === 'healthy'
             ? 'Running'
             : 'Unavailable'}
             </span>
            </div>
            <div className="service-row">
              <span>RAG Knowledge Base</span>
              <span className="service-state neutral">Configured</span>
            </div>
            <div className="service-row">
              <span>Ollama LLM</span>
              <span className="service-state neutral">Local model</span>
            </div>
            <div className="service-row">
              <span>MCP Security Tools</span>
              <span className="service-state neutral">Read-only</span>
            </div>
          </article>
        </section>

        <footer className="footer">
          <span> SENTINEL AI © 2026</span>
          <span>SECURE RAG · MCP · CYBERSECURITY</span>
        </footer>
      </main>
    </div>
  )
}

export default App
