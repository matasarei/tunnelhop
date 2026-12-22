//! Logging. The service writes `logs\service.log`, rotated to `service.1.log` at 1 MiB; the
//! interactive commands write to stderr. Secrets never reach a log: their `Debug` is redacted.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use log::{LevelFilter, Log, Metadata, Record};

const MAX_LOG_BYTES: u64 = 1024 * 1024;

enum Sink {
    Stderr,
    File {
        path: PathBuf,
        file: File,
        written: u64,
    },
}

struct Logger(Mutex<Sink>);

impl Log for Logger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        let line = format!(
            "{} {:<5} {}\n",
            rfc3339_seconds(SystemTime::now()),
            record.level(),
            record.args()
        );
        let Ok(mut sink) = self.0.lock() else { return };
        match &mut *sink {
            Sink::Stderr => {
                let _ = io::stderr().write_all(line.as_bytes());
            }
            Sink::File {
                path,
                file,
                written,
            } => {
                if *written + line.len() as u64 > MAX_LOG_BYTES
                    && let Ok(fresh) = rotate(path)
                {
                    *file = fresh;
                    *written = 0;
                }
                if file.write_all(line.as_bytes()).is_ok() {
                    *written += line.len() as u64;
                }
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut sink) = self.0.lock()
            && let Sink::File { file, .. } = &mut *sink
        {
            let _ = file.flush();
        }
    }
}

fn rotate(path: &Path) -> io::Result<File> {
    let _ = fs::rename(path, path.with_file_name("service.1.log"));
    File::create(path)
}

fn install(sink: Sink) {
    // A second call is a no-op: the first logger stays.
    if log::set_boxed_logger(Box::new(Logger(Mutex::new(sink)))).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}

/// Log to `dir\service.log`.
pub fn to_file(dir: &Path) -> io::Result<()> {
    let path = dir.join("service.log");
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let written = file.metadata()?.len();
    install(Sink::File {
        path,
        file,
        written,
    });
    // A service has no console: without this, a panic leaves only the SCM's "terminated
    // unexpectedly" behind, with nothing to say where.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log::error!("panic: {info}");
        default(info);
    }));
    Ok(())
}

pub fn to_stderr() {
    install(Sink::Stderr);
}

/// `time` as UTC to the second, `2026-12-22T14:04:05Z`: the log's timestamp format. Written
/// here, from the days-to-civil-date algorithm, so the log needs no crate for one line.
fn rfc3339_seconds(time: SystemTime) -> String {
    let secs = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX / 2),
        Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX / 2),
    };
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01, in 400-year eras starting 0000-03-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use log::Level;

    use super::*;

    fn at(secs: u64) -> String {
        rfc3339_seconds(UNIX_EPOCH + std::time::Duration::from_secs(secs))
    }

    #[test]
    fn the_timestamp_is_rfc3339_in_utc_to_the_second() {
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400 + 86_399), "2000-02-29T23:59:59Z"); // a leap day, century rule
        assert_eq!(at(1_782_137_045), "2026-06-22T14:04:05Z");
        assert_eq!(at(4_107_542_400), "2100-03-01T00:00:00Z"); // 2100 is not a leap year
        assert_eq!(at(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(at(1_798_761_600), "2027-01-01T00:00:00Z");
        // The same text the humantime call this replaces produced for a time with fractions.
        let with_nanos = UNIX_EPOCH + std::time::Duration::new(1_782_137_045, 999_999_999);
        assert_eq!(rfc3339_seconds(with_nanos), "2026-06-22T14:04:05Z");
        // Before the epoch still gives a date rather than panicking.
        assert_eq!(
            rfc3339_seconds(UNIX_EPOCH - std::time::Duration::from_secs(1)),
            "1969-12-31T23:59:59Z"
        );
    }

    fn file_logger(dir: &Path) -> Logger {
        let path = dir.join("service.log");
        let file = File::create(&path).unwrap();
        Logger(Mutex::new(Sink::File {
            path,
            file,
            written: 0,
        }))
    }

    fn write(logger: &Logger, message: &str) {
        logger.log(
            &Record::builder()
                .level(Level::Info)
                .args(format_args!("{message}"))
                .build(),
        );
    }

    #[test]
    fn the_log_rotates_once_it_would_pass_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let logger = file_logger(dir.path());
        let message = "x".repeat(1000);
        let lines_that_fit = MAX_LOG_BYTES as usize / (message.len() + 40);
        for _ in 0..lines_that_fit {
            write(&logger, &message);
        }
        assert!(!dir.path().join("service.1.log").exists());

        for _ in 0..100 {
            write(&logger, &message);
        }
        logger.flush();
        let current = fs::metadata(dir.path().join("service.log")).unwrap().len();
        let previous = fs::metadata(dir.path().join("service.1.log"))
            .unwrap()
            .len();
        assert!(previous <= MAX_LOG_BYTES, "{previous}");
        assert!(previous > MAX_LOG_BYTES / 2, "{previous}");
        assert!(current > 0 && current < MAX_LOG_BYTES / 2, "{current}");
    }

    #[test]
    fn a_line_has_a_timestamp_level_and_message() {
        let dir = tempfile::tempdir().unwrap();
        let logger = file_logger(dir.path());
        write(&logger, "hello");
        logger.flush();
        let text = fs::read_to_string(dir.path().join("service.log")).unwrap();
        let line = text.strip_suffix('\n').unwrap();
        assert!(line.ends_with(" INFO  hello"), "{line}");
        assert!(line.starts_with("20") && line.contains('T'), "{line}");
    }
}
