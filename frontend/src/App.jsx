import { useEffect, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import './App.css'


const API_URL = 'http://127.0.0.1:8001'

function App() {
  const [securityData, setSecurityData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [apiStatus, setApiStatus] = useState('checking')
  const totalEvents = securityData?.total_events ?? '—'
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

useEffect(() => {
  let isMounted = true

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

      if (isMounted) {
        setSecurityData(data)
        setError('')
      }
    } catch (err) {
      if (isMounted) {
        setError(err.message)
      }
    } finally {
      if (isMounted) {
        setLoading(false)
      }
    }
  }

  fetchSecurityData()

  const intervalId = setInterval(fetchSecurityData, 30000)

  return () => {
    isMounted = false
    clearInterval(intervalId)
  }
}, [])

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
          <a className="nav-item active" href="#overview">
            <span>◈</span> Overview
          </a>
          <a className="nav-item" href="#logs">
            <span>▤</span> Log Analyzer
          </a>
          <a className="nav-item" href="#assistant">
            <span>✧</span> AI Assistant
          </a>
          <a className="nav-item" href="#knowledge">
            <span>◫</span> Knowledge Base
          </a>
          <a className="nav-item" href="#testing">
            <span>⌘</span> Security Testing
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

        <section className="content-grid">
          <article className="panel activity-panel">
            <div className="panel-heading">
              <div>
                <h2>Recent Security Activity</h2>
                <p>Events from the sample authentication log</p>
              </div>
              <span className="live-label">● SAMPLE DATA</span>
            </div>

            {securityData?.failed_login_sources?.map((item) => (
  <div className="activity-item" key={item.source_ip}>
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

          <article className="panel system-panel">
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
