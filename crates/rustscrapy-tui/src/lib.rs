#![forbid(unsafe_code)]
//! Live terminal telemetry dashboard for RustScrapy crawls (powered by `ratatui`).
//!
//! Displays live request throughput (`RPS` sparkline), HTTP status breakdown,
//! queue/in-flight/item/error counters, latency quantiles (`p50`/`p95`/`p99`),
//! per-domain `AutoThrottle` delays, and recent crawl events. Supports interactive
//! pause/resume (`p`) and graceful cancel (`q` / `Ctrl-C`). Falls back gracefully
//! to structured log lines when stdout is not a TTY.

use std::io::{self, IsTerminal};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::{Frame, Terminal};
use rustscrapy_core::{StatsSnapshot, sanitize_for_terminal};
use rustscrapy_engine::CrawlControl;
use tokio::sync::watch;

/// Runs the live TUI dashboard until `done_rx` signals `true` or the user presses `q`/`Ctrl-C`.
pub async fn run_dashboard(
    spider_name: String,
    mut telemetry_rx: watch::Receiver<StatsSnapshot>,
    control: CrawlControl,
    mut done_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    if !io::stdout().is_terminal() {
        // Non-TTY fallback: emit periodic plain summary lines.
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let s = telemetry_rx.borrow().clone();
                    let safe_spider = sanitize_for_terminal(&spider_name, 128);
                    println!(
                        "[rustscrapy] spider={safe_spider} elapsed={}ms req={} queue={} inflight={} items={} err={}",
                        s.elapsed_ms,
                        s.responses_received,
                        s.queue_depth,
                        s.in_flight,
                        s.items_scraped,
                        s.errors
                    );
                }
            }
        }
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_tui_loop(&mut terminal, &spider_name, &mut telemetry_rx, &control, &mut done_rx).await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

async fn run_tui_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    spider_name: &str,
    telemetry_rx: &mut watch::Receiver<StatsSnapshot>,
    control: &CrawlControl,
    done_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut scroll_offset: usize = 0;
    loop {
        let snap = telemetry_rx.borrow_and_update().clone();
        terminal
            .draw(|frame| draw_dashboard(frame, spider_name, &snap, scroll_offset))
            .map_err(|err| io::Error::other(err.to_string()))?;

        if *done_rx.borrow() {
            break;
        }
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => {
                    control.cancel();
                    break;
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    control.cancel();
                    break;
                }
                KeyCode::Char('p') => {
                    control.toggle_pause();
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    scroll_offset = scroll_offset.saturating_add(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    scroll_offset = scroll_offset.saturating_sub(1);
                }
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// Renders one frame of the RustScrapy live crawl dashboard (pure, unit-testable via `TestBackend`).
pub fn draw_dashboard(frame: &mut Frame<'_>, spider_name: &str, snap: &StatsSnapshot, log_scroll: usize) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .split(area);

    // Header
    let state_span = if snap.paused {
        Span::styled(
            " PAUSED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " RUNNING ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    };
    let safe_spider = sanitize_for_terminal(spider_name, 128);
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " RustScrapy Live Dashboard ",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("| Spider: {safe_spider} | ")),
        state_span,
        Span::raw(format!(" | Elapsed: {:.1}s", snap.elapsed_ms as f64 / 1000.0)),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Crawl Status"));
    frame.render_widget(header, chunks[0]);

    // KPI Summary Row
    let kpi_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[1]);

    let rps = if snap.elapsed_ms > 0 {
        (snap.responses_received as f64) / (snap.elapsed_ms as f64 / 1000.0)
    } else {
        0.0
    };
    render_kpi(
        frame,
        kpi_cols[0],
        "Requests",
        format!(
            "{} ({rps:.1}/s)\nQueue: {} | Active: {}",
            snap.responses_received, snap.queue_depth, snap.in_flight
        ),
        Color::Cyan,
    );
    render_kpi(
        frame,
        kpi_cols[1],
        "Items & Cache",
        format!(
            "Scraped: {} | Drop: {}\nCache H/M: {}/{}",
            snap.items_scraped, snap.items_dropped, snap.cache_hits, snap.cache_misses
        ),
        Color::Green,
    );
    render_kpi(
        frame,
        kpi_cols[2],
        "Latency (ms)",
        format!(
            "p50: {} | p95: {}\np99: {} | max: {}",
            snap.latency.p50_ms, snap.latency.p95_ms, snap.latency.p99_ms, snap.latency.max_ms
        ),
        Color::Magenta,
    );
    let top_vendor = snap
        .challenge_vendor_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(v, c)| format!("{}:{c}", sanitize_for_terminal(v, 64)))
        .unwrap_or_else(|| "none".to_string());
    render_kpi(
        frame,
        kpi_cols[3],
        "Guardrails & Blockers",
        format!(
            "Err: {} | Retry: {} | CB: {}\nRobots: {} | Chlg: {} ({top_vendor})",
            snap.errors,
            snap.retries,
            snap.circuit_broken_domains.len(),
            snap.requests_dropped_robots,
            snap.challenges_detected
        ),
        Color::Yellow,
    );

    // Middle Row: RPS sparkline + Status/Domain Delay table
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[2]);

    let spark_data: Vec<u64> = if snap.rps_history.is_empty() {
        vec![0]
    } else {
        snap.rps_history.clone()
    };
    let sparkline = Sparkline::default()
        .block(Block::default().borders(Borders::ALL).title("Throughput (req/s)"))
        .data(&spark_data)
        .style(Style::default().fg(Color::Green));
    frame.render_widget(sparkline, mid_cols[0]);

    let status_rows: Vec<Row<'_>> = snap
        .status_counts
        .iter()
        .map(|(code, count)| {
            let color = if (200..300).contains(code) {
                Color::Green
            } else if (300..400).contains(code) {
                Color::Cyan
            } else if *code == 429 || *code == 403 {
                Color::Yellow
            } else {
                Color::Red
            };
            Row::new(vec![
                Cell::from(format!("HTTP {code}")).style(Style::default().fg(color)),
                Cell::from(count.to_string()),
            ])
        })
        .collect();
    let status_table = Table::new(status_rows, [Constraint::Percentage(50), Constraint::Percentage(50)])
        .block(Block::default().borders(Borders::ALL).title("HTTP Status Counts"))
        .header(Row::new(["Status", "Count"]).style(Style::default().add_modifier(Modifier::BOLD)));
    frame.render_widget(status_table, mid_cols[1]);

    // Bottom: Events log + Domain AutoThrottle delays
    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(chunks[3]);

    let total_events = snap.recent_events.len();
    let max_lines = usize::from(bot_cols[0].height.saturating_sub(2)).max(1);
    let end = total_events.saturating_sub(log_scroll.min(total_events));
    let start = end.saturating_sub(max_lines);
    let event_lines: Vec<Line<'_>> = snap.recent_events[start..end]
        .iter()
        .map(|ev| {
            let lvl_color = match ev.level.as_str() {
                "ERROR" => Color::Red,
                "WARN" => Color::Yellow,
                "DEBUG" => Color::DarkGray,
                _ => Color::Cyan,
            };
            Line::from(vec![
                Span::styled(
                    format!("[{:5}] ", sanitize_for_terminal(&ev.level, 16)),
                    Style::default().fg(lvl_color),
                ),
                Span::raw(sanitize_for_terminal(&ev.message, 1024)),
            ])
        })
        .collect();
    let events_widget = Paragraph::new(event_lines)
        .block(Block::default().borders(Borders::ALL).title("Recent Events"))
        .wrap(Wrap { trim: true });
    frame.render_widget(events_widget, bot_cols[0]);

    let delay_rows: Vec<Row<'_>> = snap
        .domain_delays_ms
        .iter()
        .map(|(dom, ms)| {
            Row::new(vec![
                Cell::from(sanitize_for_terminal(dom, 256)),
                Cell::from(format!("{ms}ms")),
            ])
        })
        .collect();
    let delays_table = Table::new(delay_rows, [Constraint::Percentage(65), Constraint::Percentage(35)])
        .block(Block::default().borders(Borders::ALL).title("AutoThrottle Delays"))
        .header(Row::new(["Domain", "Delay"]).style(Style::default().add_modifier(Modifier::BOLD)));
    frame.render_widget(delays_table, bot_cols[1]);

    // Footer keybindings
    let footer = Paragraph::new(" Keys: [p] Pause/Resume   [j/k or ↑/↓] Scroll Logs   [q / Ctrl-C] Save & Quit")
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, chunks[4]);
}

fn render_kpi(frame: &mut Frame<'_>, area: ratatui::layout::Rect, title: &str, text: String, color: Color) {
    let widget = Paragraph::new(text)
        .style(Style::default().fg(color))
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use rustscrapy_core::CrawlEvent;

    #[test]
    fn dashboard_renders_cleanly_at_standard_and_narrow_sizes() {
        let mut snap = StatsSnapshot {
            elapsed_ms: 4200,
            responses_received: 128,
            queue_depth: 12,
            in_flight: 4,
            items_scraped: 95,
            rps_history: vec![10, 22, 31, 28, 37],
            ..StatsSnapshot::default()
        };
        snap.status_counts.insert(200, 125);
        snap.status_counts.insert(404, 3);
        snap.domain_delays_ms.insert("example.com".to_string(), 500);
        snap.recent_events.push(CrawlEvent {
            timestamp_unix_ms: 1,
            level: "INFO".to_string(),
            message: "Spider opened".to_string(),
        });

        for (w, h) in [(120, 36), (80, 24)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal
                .draw(|f| draw_dashboard(f, "demo_spider", &snap, 0))
                .expect("draw");
            let buf = terminal.backend().buffer();
            let rendered: String = buf.content().iter().map(|c| c.symbol()).collect();
            assert!(rendered.contains("RustScrapy Live Dashboard"));
            assert!(rendered.contains("demo_spider"));
        }
    }

    #[test]
    fn dashboard_sanitizes_ansi_and_bidi_from_dynamic_fields() {
        let mut snap = StatsSnapshot::default();
        snap.domain_delays_ms
            .insert("ex\x1b[31mample.com\u{202E}".to_string(), 250);
        snap.recent_events.push(CrawlEvent {
            timestamp_unix_ms: 1,
            level: "IN\x1b[2JFO".to_string(),
            message: "msg\x1b]52;c;evil\x07\u{2066}ok".to_string(),
        });
        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|f| draw_dashboard(f, "sp\x1b[31mider\u{202E}", &snap, 0))
            .expect("draw");
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{2066}'));
        assert!(rendered.contains("spider"));
        assert!(rendered.contains("example.com"));
        assert!(rendered.contains("msgok"));
    }
}
