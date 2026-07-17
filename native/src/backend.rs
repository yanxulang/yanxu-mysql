use crate::abi::{self, DropResource, NativeHost};
use crate::data::Data;
use mysql::consts::{ColumnFlags, ColumnType};
use mysql::prelude::{Protocol, Queryable};
use mysql::{
    Conn, DriverError, Error as MyError, LocalInfileHandler, Opts, OptsBuilder, Params, Row,
    SslOpts, Statement, Value as MyValue,
};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const CONNECTION_MAGIC: u64 = 0x5941_4e58_554d_5953;
const STATEMENT_MAGIC: u64 = 0x5941_4e58_554d_5954;
const CANCELLATION_MAGIC: u64 = 0x5941_4e58_554d_5955;
const MAX_SQL_BYTES: usize = 1024 * 1024;
const MAX_PARAMETERS: usize = 65_535;
const MAX_ROWS: usize = 100_000;
const MAX_COLUMNS: usize = 1024;
const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

pub static CONNECTION_TYPE: &[u8] = b"yanxu.mysql.connection";
pub static STATEMENT_TYPE: &[u8] = b"yanxu.mysql.statement";
pub static CANCELLATION_TYPE: &[u8] = b"yanxu.mysql.cancellation";

#[derive(Clone, Copy)]
pub struct HostApi(pub NativeHost);

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Operation {
    Open = 1,
    Execute = 2,
    Query = 3,
    Information = 4,
    Close = 5,
    Begin = 6,
    Commit = 7,
    Rollback = 8,
    Savepoint = 9,
    RollbackTo = 10,
    Release = 11,
    Prepare = 12,
    StatementExecute = 13,
    StatementQuery = 14,
    StatementInformation = 15,
    Cancel = 16,
    Ping = 17,
    Schemas = 18,
    Tables = 19,
    TableStructure = 20,
    CancellationHandle = 21,
}

impl Operation {
    pub fn from_context(context: *mut c_void) -> Option<Self> {
        match context as usize {
            1 => Some(Self::Open),
            2 => Some(Self::Execute),
            3 => Some(Self::Query),
            4 => Some(Self::Information),
            5 => Some(Self::Close),
            6 => Some(Self::Begin),
            7 => Some(Self::Commit),
            8 => Some(Self::Rollback),
            9 => Some(Self::Savepoint),
            10 => Some(Self::RollbackTo),
            11 => Some(Self::Release),
            12 => Some(Self::Prepare),
            13 => Some(Self::StatementExecute),
            14 => Some(Self::StatementQuery),
            15 => Some(Self::StatementInformation),
            16 => Some(Self::Cancel),
            17 => Some(Self::Ping),
            18 => Some(Self::Schemas),
            19 => Some(Self::Tables),
            20 => Some(Self::TableStructure),
            21 => Some(Self::CancellationHandle),
            _ => None,
        }
    }
}

pub struct ResourceOutput {
    resource: *mut c_void,
    pub type_name: &'static [u8],
    pub parent: u64,
    pub drop_resource: DropResource,
}

impl ResourceOutput {
    fn new<T>(
        resource: Box<T>,
        type_name: &'static [u8],
        parent: u64,
        drop_resource: DropResource,
    ) -> Self {
        Self {
            resource: Box::into_raw(resource).cast::<c_void>(),
            type_name,
            parent,
            drop_resource,
        }
    }

    pub fn take_resource(&mut self) -> *mut c_void {
        std::mem::replace(&mut self.resource, std::ptr::null_mut())
    }
}

impl Drop for ResourceOutput {
    fn drop(&mut self) {
        if !self.resource.is_null() {
            unsafe { (self.drop_resource)(self.resource) };
        }
    }
}

pub enum Output {
    Value(Data),
    Resource(ResourceOutput),
}

pub struct ConnectionResource {
    magic: u64,
    connection: Option<Conn>,
    cancel_opts: Opts,
    tls_mode: String,
    tls_cipher: Option<String>,
    tls_version: Option<String>,
    server_version: String,
    server_flavor: String,
    connection_id: u32,
    transaction_active: bool,
    transaction_deadline: Option<Instant>,
    operation_control: Arc<OperationControl>,
    mariadb_json_columns: BTreeMap<(String, String, String), bool>,
}

pub struct StatementResource {
    magic: u64,
    statement: Statement,
    sql: String,
    parent_connection: u64,
}

pub struct CancellationResource {
    magic: u64,
    opts: Opts,
    connection_id: u32,
    operation_control: Arc<OperationControl>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CancelStatus {
    None,
    Sending,
    Sent,
    Failed(&'static str),
}

struct OperationState {
    active: bool,
    request_id: Option<String>,
    cancel_status: CancelStatus,
}

struct OperationControl {
    state: Mutex<OperationState>,
    changed: Condvar,
}

impl OperationControl {
    fn new() -> Self {
        Self {
            state: Mutex::new(OperationState {
                active: false,
                request_id: None,
                cancel_status: CancelStatus::None,
            }),
            changed: Condvar::new(),
        }
    }

    fn begin(&self, request_id: Option<&str>) -> Result<(), &'static str> {
        let mut state = self.state.lock().map_err(|_| "MYSQL_CANCEL_STATE")?;
        if state.active {
            return Err("MYSQL_CONNECTION_BUSY");
        }
        state.active = true;
        state.request_id = request_id.map(str::to_owned);
        state.cancel_status = CancelStatus::None;
        self.changed.notify_all();
        Ok(())
    }

    fn finish(&self) -> Result<CancelStatus, &'static str> {
        let mut state = self.state.lock().map_err(|_| "MYSQL_CANCEL_STATE")?;
        while state.cancel_status == CancelStatus::Sending {
            state = self.changed.wait(state).map_err(|_| "MYSQL_CANCEL_STATE")?;
        }
        let status = state.cancel_status;
        state.active = false;
        state.request_id = None;
        state.cancel_status = CancelStatus::None;
        self.changed.notify_all();
        Ok(status)
    }

    fn request_cancel<F>(&self, request_id: Option<&str>, send: F) -> Result<bool, &'static str>
    where
        F: FnOnce() -> Result<(), &'static str>,
    {
        {
            let mut state = self.state.lock().map_err(|_| "MYSQL_CANCEL_STATE")?;
            loop {
                if !state.active {
                    return Ok(false);
                }
                if let Some(request_id) = request_id
                    && state.request_id.as_deref() != Some(request_id)
                {
                    return Err("MYSQL_CANCEL_REQUEST");
                }
                match state.cancel_status {
                    CancelStatus::Sending => {
                        state = self.changed.wait(state).map_err(|_| "MYSQL_CANCEL_STATE")?;
                    }
                    CancelStatus::Sent => return Ok(true),
                    CancelStatus::Failed(code) => return Err(code),
                    CancelStatus::None => {
                        state.cancel_status = CancelStatus::Sending;
                        break;
                    }
                }
            }
        }

        let result = send();
        let mut state = self.state.lock().map_err(|_| "MYSQL_CANCEL_STATE")?;
        state.cancel_status = match result {
            Ok(()) => CancelStatus::Sent,
            Err(code) => CancelStatus::Failed(code),
        };
        self.changed.notify_all();
        result.map(|_| true)
    }

    #[cfg(test)]
    fn active_request_is(&self, request_id: &str) -> bool {
        self.state
            .lock()
            .map(|state| state.active && state.request_id.as_deref() == Some(request_id))
            .unwrap_or(false)
    }
}

struct OpenSettings {
    primary: Opts,
    fallback: Option<Opts>,
    tls_label: String,
}

#[derive(Default)]
struct OperationOptions {
    timeout: Option<u64>,
    request_id: Option<String>,
}

struct QueryOutput {
    columns: Vec<String>,
    rows: Vec<Data>,
    metadata: Vec<Data>,
    mariadb_json_candidates: Vec<Option<ColumnSource>>,
    affected_rows: u64,
    last_insert_id: Option<u64>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ColumnSource {
    schema: String,
    table: String,
    column: String,
}

enum NativeFailure {
    Database(MyError),
    Code(&'static str),
}

impl From<MyError> for NativeFailure {
    fn from(error: MyError) -> Self {
        Self::Database(error)
    }
}

pub unsafe fn call(
    operation: Operation,
    arguments: &[Data],
    host: HostApi,
) -> Result<Output, &'static str> {
    match operation {
        Operation::Open => open(arguments).map(Output::Resource),
        Operation::Execute | Operation::Query => {
            require_range(arguments, 3, 4)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            let sql = text(&arguments[1])?;
            let parameters = parameters(&arguments[2])?;
            let options = operation_options(arguments.get(3))?;
            let value = if matches!(operation, Operation::Query) {
                query_sql(
                    resource,
                    sql,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            } else {
                execute_sql(
                    resource,
                    sql,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            };
            Ok(Output::Value(value))
        }
        Operation::Information => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(information(resource)))
        }
        Operation::Close => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            resource.connection.take();
            resource.transaction_active = false;
            resource.transaction_deadline = None;
            Ok(Output::Value(success_response(0, None, BTreeMap::new())))
        }
        Operation::Begin => {
            require_count(arguments, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(begin_transaction(
                resource,
                map(&arguments[1])?,
            )))
        }
        Operation::Commit | Operation::Rollback => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(finish_transaction(resource, operation)))
        }
        Operation::Savepoint | Operation::RollbackTo | Operation::Release => {
            require_count(arguments, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(savepoint_control(
                resource,
                operation,
                text(&arguments[1])?,
            )))
        }
        Operation::Prepare => {
            require_range(arguments, 2, 3)?;
            let (handle, resource) = unsafe { connection_resource_with_handle(arguments, host) }?;
            prepare_statement(
                resource,
                handle,
                text(&arguments[1])?,
                timeout_argument(arguments.get(2))?,
            )
            .map(Output::Resource)
        }
        Operation::StatementExecute | Operation::StatementQuery => {
            require_range(arguments, 2, 3)?;
            let (statement, resource) = unsafe { prepared_context(arguments, host) }?;
            let parameters = parameters(&arguments[1])?;
            let options = operation_options(arguments.get(2))?;
            let value = if matches!(operation, Operation::StatementQuery) {
                query_prepared(
                    resource,
                    statement,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            } else {
                execute_prepared(
                    resource,
                    statement,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            };
            Ok(Output::Value(value))
        }
        Operation::StatementInformation => {
            require_count(arguments, 1)?;
            let statement = unsafe { statement_resource(arguments, host) }?;
            Ok(Output::Value(statement_information(statement)))
        }
        Operation::Cancel => {
            require_count(arguments, 2)?;
            let resource = unsafe { cancellation_resource(arguments, host) }?;
            Ok(Output::Value(cancel_request(
                resource,
                request_id(&arguments[1])?,
            )))
        }
        Operation::Ping => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(ping(resource)))
        }
        Operation::Schemas => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(schema_list(resource)))
        }
        Operation::Tables => {
            require_range(arguments, 1, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            let schema = match arguments.get(1) {
                None | Some(Data::Nil) => None,
                Some(value) => Some(text(value)?),
            };
            Ok(Output::Value(table_list(resource, schema)))
        }
        Operation::TableStructure => {
            require_count(arguments, 3)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(table_structure(
                resource,
                text(&arguments[1])?,
                text(&arguments[2])?,
            )))
        }
        Operation::CancellationHandle => {
            require_count(arguments, 1)?;
            let (handle, resource) = unsafe { connection_resource_with_handle(arguments, host) }?;
            cancellation_handle(resource, handle).map(Output::Resource)
        }
    }
}

fn open(arguments: &[Data]) -> Result<ResourceOutput, &'static str> {
    require_count(arguments, 1)?;
    let resource = open_connection(map(&arguments[0])?)?;
    Ok(ResourceOutput::new(
        Box::new(resource),
        CONNECTION_TYPE,
        0,
        drop_connection,
    ))
}

fn open_connection(values: &BTreeMap<String, Data>) -> Result<ConnectionResource, &'static str> {
    let settings = parse_open_settings(values)?;
    let (mut connection, effective_opts) = connect(settings.primary, settings.fallback)?;
    let version_tuple = connection.server_version();
    let connection_id = connection.connection_id();
    let tls_requested = effective_opts.get_ssl_opts().is_some();
    let (server_version, version_comment) = connection
        .query_first::<(String, String), _>("SELECT VERSION(), @@version_comment")
        .map_err(|error| connect_error_code(&error, tls_requested))?
        .unwrap_or_else(|| {
            (
                format!(
                    "{}.{}.{}",
                    version_tuple.0, version_tuple.1, version_tuple.2
                ),
                String::new(),
            )
        });
    let flavor = if server_version.to_ascii_lowercase().contains("mariadb")
        || version_comment.to_ascii_lowercase().contains("mariadb")
    {
        "MariaDB"
    } else {
        "MySQL"
    };
    let tls_cipher =
        nonempty_session_status(&mut connection, "SHOW SESSION STATUS LIKE 'Ssl_cipher'");
    let tls_version =
        nonempty_session_status(&mut connection, "SHOW SESSION STATUS LIKE 'Ssl_version'");
    Ok(ConnectionResource {
        magic: CONNECTION_MAGIC,
        connection: Some(connection),
        cancel_opts: effective_opts,
        tls_mode: settings.tls_label,
        tls_cipher,
        tls_version,
        server_version,
        server_flavor: flavor.into(),
        connection_id,
        transaction_active: false,
        transaction_deadline: None,
        operation_control: Arc::new(OperationControl::new()),
        mariadb_json_columns: BTreeMap::new(),
    })
}

fn nonempty_session_status(connection: &mut Conn, sql: &str) -> Option<String> {
    connection
        .query_first::<(String, String), _>(sql)
        .ok()
        .flatten()
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

fn parse_open_settings(values: &BTreeMap<String, Data>) -> Result<OpenSettings, &'static str> {
    let mut builder = match values.get("地址") {
        None => OptsBuilder::new(),
        Some(Data::String(address))
            if valid_config_text(address) && address.len() <= MAX_CONFIG_BYTES =>
        {
            let opts = Opts::from_url(address).map_err(|_| "MYSQL_OPEN_ADDRESS")?;
            OptsBuilder::from_opts(opts)
        }
        Some(_) => return Err("MYSQL_OPEN_ADDRESS"),
    };
    if values.contains_key("主机") {
        builder = builder.ip_or_hostname(Some(required_text(values, "主机", 255)?));
    }
    if values.contains_key("端口") {
        builder = builder.tcp_port(optional_integer(values, "端口", 3306, 1, 65_535)? as u16);
    }
    if values.contains_key("用户") {
        builder = builder.user(Some(required_text(values, "用户", 512)?));
    }
    if let Some(password) = values.get("密码") {
        let password = password.as_text().ok_or("MYSQL_OPEN_PASSWORD")?;
        if !valid_config_text(password) || password.len() > MAX_CONFIG_BYTES {
            return Err("MYSQL_OPEN_PASSWORD");
        }
        builder = builder.pass(Some(password));
    }
    if values.contains_key("数据库") {
        builder = builder.db_name(Some(required_text(values, "数据库", 512)?));
    }
    let options = match values.get("选项") {
        None => None,
        Some(Data::Map(options)) => Some(options),
        Some(_) => return Err("MYSQL_OPEN_OPTIONS"),
    };
    let connect_timeout = option_value(values, options, "连接超时毫秒")
        .map(|value| bounded_integer(value, 1, 604_800_000, "MYSQL_OPEN_TIMEOUT"))
        .transpose()?
        .unwrap_or(10_000);
    let read_timeout = option_value(values, options, "读取超时毫秒")
        .map(|value| bounded_integer(value, 1, 604_800_000, "MYSQL_OPEN_TIMEOUT"))
        .transpose()?;
    let write_timeout = option_value(values, options, "写入超时毫秒")
        .map(|value| bounded_integer(value, 1, 604_800_000, "MYSQL_OPEN_TIMEOUT"))
        .transpose()?;
    builder = builder
        .prefer_socket(false)
        .tcp_connect_timeout(Some(Duration::from_millis(connect_timeout as u64)))
        .read_timeout(read_timeout.map(|value| Duration::from_millis(value as u64)))
        .write_timeout(write_timeout.map(|value| Duration::from_millis(value as u64)))
        .init(vec!["SET NAMES utf8mb4", "SET time_zone = '+00:00'"])
        .local_infile_handler(Some(LocalInfileHandler::new(|_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LOCAL INFILE is disabled",
            ))
        })));
    let base: Opts = builder.into();
    if base.get_user().is_none() || base.get_db_name().is_none() {
        return Err("MYSQL_OPEN_CONFIG");
    }
    let tls_label = optional_text(values, "TLS", "验证完整")?;
    let root_path = option_value(values, options, "根证书路径")
        .map(|value| {
            let value = value.as_text().ok_or("MYSQL_OPEN_TLS_ROOT")?;
            if value.trim().is_empty() || value.len() > 4096 || !valid_config_text(value) {
                return Err("MYSQL_OPEN_TLS_ROOT");
            }
            Ok(PathBuf::from(value))
        })
        .transpose()?;
    let ssl = SslOpts::default().with_root_cert_path(root_path);
    match tls_label {
        "禁用" => Ok(OpenSettings {
            primary: OptsBuilder::from_opts(base).ssl_opts(None).into(),
            fallback: None,
            tls_label: tls_label.into(),
        }),
        "优先" => Ok(OpenSettings {
            primary: OptsBuilder::from_opts(base.clone())
                .ssl_opts(Some(ssl))
                .into(),
            fallback: Some(OptsBuilder::from_opts(base).ssl_opts(None).into()),
            tls_label: tls_label.into(),
        }),
        "要求" | "验证完整" => Ok(OpenSettings {
            primary: OptsBuilder::from_opts(base).ssl_opts(Some(ssl)).into(),
            fallback: None,
            tls_label: tls_label.into(),
        }),
        _ => Err("MYSQL_OPEN_TLS"),
    }
}

fn connect(primary: Opts, fallback: Option<Opts>) -> Result<(Conn, Opts), &'static str> {
    let tls_requested = primary.get_ssl_opts().is_some();
    match Conn::new(primary.clone()) {
        Ok(connection) => Ok((connection, primary)),
        Err(error)
            if fallback.is_some()
                && matches!(error, MyError::DriverError(DriverError::TlsNotSupported)) =>
        {
            let fallback = fallback.unwrap();
            Conn::new(fallback.clone())
                .map(|connection| (connection, fallback))
                .map_err(|error| connect_error_code(&error, false))
        }
        Err(error) => Err(connect_error_code(&error, tls_requested)),
    }
}

fn run_operation<T, F>(
    resource: &mut ConnectionResource,
    timeout: Option<u64>,
    request_id: Option<&str>,
    operation: F,
) -> Result<T, NativeFailure>
where
    F: FnOnce(&mut Conn) -> Result<T, NativeFailure>,
{
    if resource.connection.is_none() {
        return Err(NativeFailure::Code("MYSQL_CONNECTION_CLOSED"));
    }
    let timeout = effective_timeout(resource, timeout)?;
    let operation_control = Arc::clone(&resource.operation_control);
    operation_control
        .begin(request_id)
        .map_err(NativeFailure::Code)?;
    let opts = resource.cancel_opts.clone();
    let connection_id = resource.connection_id;
    let fired = Arc::new(AtomicBool::new(false));
    let (finished, timer) = timeout.map_or((None, None), |timeout| {
        let fired_for_thread = Arc::clone(&fired);
        let control_for_thread = Arc::clone(&operation_control);
        let (finished, receiver) = mpsc::channel();
        let timer = thread::spawn(move || {
            if matches!(
                receiver.recv_timeout(Duration::from_millis(timeout)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                fired_for_thread.store(true, Ordering::Release);
                let _ = control_for_thread.request_cancel(None, || send_kill(&opts, connection_id));
            }
        });
        (Some(finished), Some(timer))
    });
    let result = operation(resource.connection.as_mut().unwrap());
    if let Some(finished) = finished {
        let _ = finished.send(());
    }
    let timer_failed = timer.is_some_and(|timer| timer.join().is_err());
    let cancel_status = match operation_control.finish() {
        Ok(status) => status,
        Err(code) => {
            resource.connection.take();
            return Err(NativeFailure::Code(code));
        }
    };
    let server_confirmed_cancel = result_is_query_cancelled(&result);
    if timer_failed {
        resource.connection.take();
        return Err(NativeFailure::Code("MYSQL_CANCEL_THREAD"));
    }
    if fired.load(Ordering::Acquire) {
        if reconnect_resource(resource).is_err() {
            resource.connection.take();
        }
        return Err(NativeFailure::Code("TIMEOUT"));
    }
    if cancel_status == CancelStatus::Sent {
        if !server_confirmed_cancel {
            resource.connection.take();
            return Err(NativeFailure::Code("MYSQL_CANCEL_RACE"));
        }
        reconnect_resource(resource)?;
    } else if server_confirmed_cancel {
        reconnect_resource(resource)?;
    }
    result
}

fn reconnect_resource(resource: &mut ConnectionResource) -> Result<(), NativeFailure> {
    resource.connection.take();
    let connection = Conn::new(resource.cancel_opts.clone())?;
    resource.connection_id = connection.connection_id();
    resource.connection = Some(connection);
    resource.transaction_active = false;
    resource.transaction_deadline = None;
    Ok(())
}

fn effective_timeout(
    resource: &ConnectionResource,
    requested: Option<u64>,
) -> Result<Option<u64>, NativeFailure> {
    let transaction = resource.transaction_deadline.map(|deadline| {
        deadline
            .checked_duration_since(Instant::now())
            .map(|value| value.as_millis().max(1) as u64)
            .unwrap_or(0)
    });
    if transaction == Some(0) {
        return Err(NativeFailure::Code("TIMEOUT"));
    }
    Ok(match (requested, transaction) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    })
}

fn result_is_query_cancelled<T>(result: &Result<T, NativeFailure>) -> bool {
    matches!(
        result,
        Err(NativeFailure::Database(MyError::MySqlError(error))) if error.code == 1317
    )
}

fn execute_sql(
    resource: &mut ConnectionResource,
    sql: &str,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let normalized_sql = normalize_placeholders(sql);
    let next_transaction_state = transaction_state_after(sql, resource.transaction_active);
    let result = run_operation(resource, timeout, request_id, |connection| {
        if parameters.is_empty() && uses_text_protocol(&normalized_sql) {
            collect_result(connection.query_iter(&normalized_sql)?)
        } else {
            let statement = connection.prep(&normalized_sql)?;
            let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
            collect_result(connection.exec_iter(&statement, Params::Positional(values))?)
        }
    });
    match result {
        Ok(output) => {
            resource.mariadb_json_columns.clear();
            resource.transaction_active = next_transaction_state;
            if !next_transaction_state {
                resource.transaction_deadline = None;
            }
            success_response(
                output.affected_rows,
                output.last_insert_id,
                native_metadata(resource, output.metadata),
            )
        }
        Err(error) => native_failure_response(error),
    }
}

fn query_sql(
    resource: &mut ConnectionResource,
    sql: &str,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let normalized_sql = normalize_placeholders(sql);
    let result = run_operation(resource, timeout, request_id, |connection| {
        let statement = connection.prep(&normalized_sql)?;
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        collect_result(connection.exec_iter(&statement, Params::Positional(values))?)
    });
    match result {
        Ok(mut output) => match decode_mariadb_json_aliases(resource, &mut output) {
            Ok(()) => query_response(output, resource),
            Err(error) => native_failure_response(error),
        },
        Err(error) => native_failure_response(error),
    }
}

fn collect_result<T: Protocol>(
    mut result: mysql::QueryResult<'_, '_, '_, T>,
) -> Result<QueryOutput, NativeFailure> {
    let affected_rows = result.affected_rows();
    let last_insert_id = result.last_insert_id();
    let columns = result.columns().as_ref().to_vec();
    if columns.len() > MAX_COLUMNS {
        return Err(NativeFailure::Code("MYSQL_COLUMN_LIMIT"));
    }
    let names = columns
        .iter()
        .map(|column| column.name_str().into_owned())
        .collect::<Vec<_>>();
    if names.iter().collect::<BTreeSet<_>>().len() != names.len() {
        return Err(NativeFailure::Code("MYSQL_COLUMN_DUPLICATE"));
    }
    let metadata = columns
        .iter()
        .enumerate()
        .map(|(index, column)| column_metadata(index, column))
        .collect::<Vec<_>>();
    let mariadb_json_candidates = columns
        .iter()
        .map(mariadb_json_candidate)
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut bytes = 0_usize;
    for row in &mut result {
        if rows.len() >= MAX_ROWS {
            return Err(NativeFailure::Code("MYSQL_ROW_LIMIT"));
        }
        let row = row?;
        let mut mapped = BTreeMap::new();
        for (index, (name, column)) in names.iter().zip(columns.iter()).enumerate() {
            let value = row
                .as_ref(index)
                .ok_or(NativeFailure::Code("MYSQL_RESULT_TYPE"))?;
            let value = decode_value(value, column)?;
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(data_size(&value));
            if bytes > MAX_RESULT_BYTES {
                return Err(NativeFailure::Code("MYSQL_RESULT_LIMIT"));
            }
            mapped.insert(name.clone(), value);
        }
        rows.push(Data::Map(mapped));
    }
    Ok(QueryOutput {
        columns: names,
        rows,
        metadata,
        mariadb_json_candidates,
        affected_rows,
        last_insert_id,
    })
}

fn prepare_statement(
    resource: &mut ConnectionResource,
    parent_connection: u64,
    sql: &str,
    timeout: Option<u64>,
) -> Result<ResourceOutput, &'static str> {
    validate_sql_and_parameters(sql, &[])?;
    let normalized_sql = normalize_placeholders(sql);
    let statement = run_operation(resource, timeout, None, |connection| {
        Ok(connection.prep(&normalized_sql)?)
    })
    .map_err(native_failure_code)?;
    Ok(ResourceOutput::new(
        Box::new(StatementResource {
            magic: STATEMENT_MAGIC,
            statement,
            sql: sql.into(),
            parent_connection,
        }),
        STATEMENT_TYPE,
        parent_connection,
        drop_statement,
    ))
}

fn execute_prepared(
    resource: &mut ConnectionResource,
    statement: &StatementResource,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if parameters.len() > MAX_PARAMETERS {
        return failure_response("MYSQL_PARAMETER_LIMIT");
    }
    let statement = statement.statement.clone();
    let result = run_operation(resource, timeout, request_id, |connection| {
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        collect_result(connection.exec_iter(&statement, Params::Positional(values))?)
    });
    match result {
        Ok(output) => {
            resource.mariadb_json_columns.clear();
            success_response(
                output.affected_rows,
                output.last_insert_id,
                native_metadata(resource, output.metadata),
            )
        }
        Err(error) => native_failure_response(error),
    }
}

fn query_prepared(
    resource: &mut ConnectionResource,
    statement: &StatementResource,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if parameters.len() > MAX_PARAMETERS {
        return failure_response("MYSQL_PARAMETER_LIMIT");
    }
    let statement = statement.statement.clone();
    let result = run_operation(resource, timeout, request_id, |connection| {
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        collect_result(connection.exec_iter(&statement, Params::Positional(values))?)
    });
    match result {
        Ok(mut output) => match decode_mariadb_json_aliases(resource, &mut output) {
            Ok(()) => query_response(output, resource),
            Err(error) => native_failure_response(error),
        },
        Err(error) => native_failure_response(error),
    }
}

fn statement_information(statement: &StatementResource) -> Data {
    let mut info = BTreeMap::new();
    info.insert("SQL".into(), Data::String(statement.sql.clone()));
    info.insert(
        "参数数".into(),
        Data::Integer(i64::from(statement.statement.num_params())),
    );
    info.insert(
        "列".into(),
        Data::Array(
            statement
                .statement
                .columns()
                .iter()
                .enumerate()
                .map(|(index, column)| column_metadata(index, column))
                .collect(),
        ),
    );
    info.insert(
        "资源类型".into(),
        Data::String(String::from_utf8_lossy(STATEMENT_TYPE).into_owned()),
    );
    Data::Map(info)
}

fn begin_transaction(resource: &mut ConnectionResource, options: &BTreeMap<String, Data>) -> Data {
    if resource.transaction_active {
        return failure_response("MYSQL_TRANSACTION_ACTIVE");
    }
    let isolation = match optional_text(options, "隔离级别", "默认") {
        Ok("默认") => None,
        Ok("读未提交") => Some("READ UNCOMMITTED"),
        Ok("读已提交") => Some("READ COMMITTED"),
        Ok("可重复读") => Some("REPEATABLE READ"),
        Ok("串行化") => Some("SERIALIZABLE"),
        _ => return failure_response("MYSQL_TRANSACTION_ISOLATION"),
    };
    let read_only = match optional_bool(options, "只读", false) {
        Ok(value) => value,
        Err(code) => return failure_response(code),
    };
    let timeout = match options.get("超时毫秒") {
        None | Some(Data::Nil) => None,
        Some(value) => match bounded_integer(value, 1, 604_800_000, "MYSQL_TRANSACTION_TIMEOUT") {
            Ok(value) => Some(value as u64),
            Err(code) => return failure_response(code),
        },
    };
    let Some(connection) = resource.connection.as_mut() else {
        return failure_response("MYSQL_CONNECTION_CLOSED");
    };
    if let Some(isolation) = isolation
        && connection
            .query_drop(format!("SET TRANSACTION ISOLATION LEVEL {isolation}"))
            .is_err()
    {
        return failure_response("MYSQL_TRANSACTION_BEGIN");
    }
    let start = if read_only {
        "START TRANSACTION READ ONLY"
    } else {
        "START TRANSACTION READ WRITE"
    };
    match connection.query_drop(start) {
        Ok(()) => {
            resource.transaction_active = true;
            resource.transaction_deadline =
                timeout.and_then(|value| Instant::now().checked_add(Duration::from_millis(value)));
            success_response(0, None, native_metadata(resource, Vec::new()))
        }
        Err(error) => mysql_failure(&error),
    }
}

fn finish_transaction(resource: &mut ConnectionResource, operation: Operation) -> Data {
    if !resource.transaction_active {
        return failure_response("MYSQL_TRANSACTION_INACTIVE");
    }
    let sql = if matches!(operation, Operation::Commit) {
        "COMMIT"
    } else {
        "ROLLBACK"
    };
    let Some(connection) = resource.connection.as_mut() else {
        return failure_response("MYSQL_CONNECTION_CLOSED");
    };
    match connection.query_drop(sql) {
        Ok(()) => {
            resource.transaction_active = false;
            resource.transaction_deadline = None;
            success_response(0, None, native_metadata(resource, Vec::new()))
        }
        Err(error) => mysql_failure(&error),
    }
}

fn savepoint_control(resource: &mut ConnectionResource, operation: Operation, name: &str) -> Data {
    if !resource.transaction_active {
        return failure_response("MYSQL_TRANSACTION_INACTIVE");
    }
    let name = match quote_identifier(name, "MYSQL_SAVEPOINT_NAME") {
        Ok(name) => name,
        Err(code) => return failure_response(code),
    };
    let sql = match operation {
        Operation::Savepoint => format!("SAVEPOINT {name}"),
        Operation::RollbackTo => format!("ROLLBACK TO SAVEPOINT {name}"),
        Operation::Release => format!("RELEASE SAVEPOINT {name}"),
        _ => unreachable!(),
    };
    let Some(connection) = resource.connection.as_mut() else {
        return failure_response("MYSQL_CONNECTION_CLOSED");
    };
    match connection.query_drop(sql) {
        Ok(()) => success_response(0, None, native_metadata(resource, Vec::new())),
        Err(error) => mysql_failure(&error),
    }
}

fn quote_identifier(name: &str, code: &'static str) -> Result<String, &'static str> {
    if name.trim().is_empty() || name.len() > 128 || name.as_bytes().contains(&0) {
        return Err(code);
    }
    Ok(format!("`{}`", name.replace('`', "``")))
}

fn cancellation_handle(
    resource: &ConnectionResource,
    parent_connection: u64,
) -> Result<ResourceOutput, &'static str> {
    if resource.connection.is_none() {
        return Err("MYSQL_CONNECTION_CLOSED");
    }
    Ok(ResourceOutput::new(
        Box::new(CancellationResource {
            magic: CANCELLATION_MAGIC,
            opts: resource.cancel_opts.clone(),
            connection_id: resource.connection_id,
            operation_control: Arc::clone(&resource.operation_control),
        }),
        CANCELLATION_TYPE,
        parent_connection,
        drop_cancellation,
    ))
}

fn cancel_request(resource: &CancellationResource, request_id: &str) -> Data {
    match resource
        .operation_control
        .request_cancel(Some(request_id), || {
            send_kill(&resource.opts, resource.connection_id)
        }) {
        Ok(sent) => {
            let mut response = BTreeMap::new();
            response.insert("成功".into(), Data::Bool(true));
            response.insert("已发送".into(), Data::Bool(sent));
            Data::Map(response)
        }
        Err(code) => failure_response(code),
    }
}

fn send_kill(opts: &Opts, connection_id: u32) -> Result<(), &'static str> {
    let mut killer = Conn::new(opts.clone()).map_err(|_| "MYSQL_CANCEL_CONNECT")?;
    killer
        .query_drop(format!("KILL QUERY {connection_id}"))
        .map_err(|_| "MYSQL_CANCEL_SEND")
}

fn ping(resource: &mut ConnectionResource) -> Data {
    let Some(connection) = resource.connection.as_mut() else {
        return failure_response("MYSQL_CONNECTION_CLOSED");
    };
    match connection.ping() {
        Ok(()) => {
            let mut response = BTreeMap::new();
            response.insert("成功".into(), Data::Bool(true));
            response.insert(
                "连接标识".into(),
                Data::Integer(i64::from(resource.connection_id)),
            );
            Data::Map(response)
        }
        Err(error) => mysql_failure(&error),
    }
}

fn schema_list(resource: &mut ConnectionResource) -> Data {
    catalog_operation(resource, |connection| {
        let schemas = connection.query_map(
            "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME",
            Data::String,
        )?;
        Ok(Data::Array(schemas))
    })
}

fn table_list(resource: &mut ConnectionResource, schema: Option<&str>) -> Data {
    if schema.is_some_and(|value| !valid_catalog_name(value)) {
        return failure_response("MYSQL_SCHEMA_NAME");
    }
    catalog_operation(resource, |connection| {
        let schema = match schema {
            Some(value) => value.to_owned(),
            None => connection
                .query_first::<String, _>("SELECT DATABASE()")?
                .ok_or_else(|| MyError::DriverError(DriverError::SetupError))?,
        };
        let values = connection.exec_map(
            "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME",
            (schema,),
            |(schema, name, kind): (String, String, String)| {
                Data::Map(BTreeMap::from([
                    ("模式".into(), Data::String(schema)),
                    ("名称".into(), Data::String(name)),
                    ("种类".into(), Data::String(table_kind(&kind).into())),
                ]))
            },
        )?;
        Ok(Data::Array(values))
    })
}

fn table_structure(resource: &mut ConnectionResource, schema: &str, table: &str) -> Data {
    if !valid_catalog_name(schema) || !valid_catalog_name(table) {
        return failure_response("MYSQL_TABLE_NAME");
    }
    catalog_operation(resource, |connection| {
        let overview = connection.exec_first::<Row, _, _>(
            "SELECT TABLE_TYPE, ENGINE, TABLE_COLLATION, TABLE_COMMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
            (schema, table),
        )?;
        let Some(overview) = overview else {
            return Ok(missing_table_structure(schema, table));
        };
        let kind = overview.get::<String, _>(0).unwrap_or_default();
        let (columns, primary) = column_information(connection, schema, table)?;
        let constraints = constraint_information(connection, schema, table)?;
        let indexes = index_information(connection, schema, table)?;
        let foreign_keys = foreign_key_information(connection, schema, table)?;
        Ok(Data::Map(BTreeMap::from([
            ("存在".into(), Data::Bool(true)),
            ("模式".into(), Data::String(schema.into())),
            ("名称".into(), Data::String(table.into())),
            ("种类".into(), Data::String(table_kind(&kind).into())),
            (
                "引擎".into(),
                overview
                    .get::<Option<String>, _>(1)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "排序规则".into(),
                overview
                    .get::<Option<String>, _>(2)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "注释".into(),
                overview
                    .get::<Option<String>, _>(3)
                    .flatten()
                    .filter(|value| !value.is_empty())
                    .map_or(Data::Nil, Data::String),
            ),
            ("列".into(), Data::Array(columns)),
            ("主键".into(), Data::Array(primary)),
            ("约束".into(), Data::Array(constraints)),
            ("索引".into(), Data::Array(indexes)),
            ("外键".into(), Data::Array(foreign_keys)),
        ])))
    })
}

fn column_information(
    connection: &mut Conn,
    schema: &str,
    table: &str,
) -> Result<(Vec<Data>, Vec<Data>), MyError> {
    let rows: Vec<Row> = connection.exec(
        "SELECT COLUMN_NAME, ORDINAL_POSITION, COLUMN_DEFAULT, IS_NULLABLE, DATA_TYPE, COLUMN_TYPE, CHARACTER_MAXIMUM_LENGTH, NUMERIC_PRECISION, NUMERIC_SCALE, DATETIME_PRECISION, COLUMN_KEY, EXTRA, COLLATION_NAME, GENERATION_EXPRESSION, COLUMN_COMMENT FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
        (schema, table),
    )?;
    let mut columns = Vec::new();
    let mut primary = Vec::new();
    for row in rows {
        let name = row.get::<String, _>(0).unwrap_or_default();
        let key = row.get::<String, _>(10).unwrap_or_default();
        let extra = row.get::<String, _>(11).unwrap_or_default();
        if key == "PRI" {
            primary.push(Data::String(name.clone()));
        }
        columns.push(Data::Map(BTreeMap::from([
            ("名称".into(), Data::String(name)),
            (
                "序号".into(),
                row.get::<u64, _>(1)
                    .map(|value| value.saturating_sub(1))
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "默认值".into(),
                row.get::<Option<String>, _>(2)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "可空".into(),
                Data::Bool(row.get::<String, _>(3).is_some_and(|value| value == "YES")),
            ),
            (
                "类型".into(),
                Data::String(row.get::<String, _>(4).unwrap_or_default()),
            ),
            (
                "数据库类型".into(),
                Data::String(row.get::<String, _>(5).unwrap_or_default()),
            ),
            (
                "最大长度".into(),
                row.get::<Option<u64>, _>(6)
                    .flatten()
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "数值精度".into(),
                row.get::<Option<u64>, _>(7)
                    .flatten()
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "数值刻度".into(),
                row.get::<Option<u64>, _>(8)
                    .flatten()
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "时间精度".into(),
                row.get::<Option<u64>, _>(9)
                    .flatten()
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            ("键".into(), Data::String(key)),
            ("附加".into(), Data::String(extra.clone())),
            (
                "自增".into(),
                Data::Bool(extra.to_ascii_lowercase().contains("auto_increment")),
            ),
            (
                "生成".into(),
                Data::Bool(extra.to_ascii_lowercase().contains("generated")),
            ),
            (
                "排序规则".into(),
                row.get::<Option<String>, _>(12)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "生成表达式".into(),
                row.get::<Option<String>, _>(13)
                    .flatten()
                    .filter(|value| !value.is_empty())
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "注释".into(),
                row.get::<Option<String>, _>(14)
                    .flatten()
                    .filter(|value| !value.is_empty())
                    .map_or(Data::Nil, Data::String),
            ),
        ])));
    }
    Ok((columns, primary))
}

fn constraint_information(
    connection: &mut Conn,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, MyError> {
    let rows: Vec<Row> = connection.exec(
        "SELECT tc.CONSTRAINT_NAME, tc.CONSTRAINT_TYPE, cc.CHECK_CLAUSE FROM information_schema.TABLE_CONSTRAINTS AS tc LEFT JOIN information_schema.CHECK_CONSTRAINTS AS cc ON cc.CONSTRAINT_SCHEMA = tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME = tc.CONSTRAINT_NAME WHERE tc.TABLE_SCHEMA = ? AND tc.TABLE_NAME = ? ORDER BY tc.CONSTRAINT_NAME",
        (schema, table),
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let kind = row.get::<String, _>(1).unwrap_or_default();
            Data::Map(BTreeMap::from([
                (
                    "名称".into(),
                    Data::String(row.get::<String, _>(0).unwrap_or_default()),
                ),
                ("种类".into(), Data::String(constraint_kind(&kind).into())),
                (
                    "定义".into(),
                    row.get::<Option<String>, _>(2)
                        .flatten()
                        .map_or(Data::Nil, Data::String),
                ),
                ("已验证".into(), Data::Bool(true)),
            ]))
        })
        .collect())
}

struct IndexInfo {
    unique: bool,
    primary: bool,
    kind: String,
    columns: Vec<Data>,
}

fn index_information(
    connection: &mut Conn,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, MyError> {
    let rows: Vec<Row> = connection.exec(
        "SELECT INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, COLLATION, SUB_PART, INDEX_TYPE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX",
        (schema, table),
    )?;
    let mut indexes = BTreeMap::<String, IndexInfo>::new();
    for row in rows {
        let name = row.get::<String, _>(0).unwrap_or_default();
        let entry = indexes.entry(name.clone()).or_insert_with(|| IndexInfo {
            unique: row.get::<u8, _>(1).is_some_and(|value| value == 0),
            primary: name == "PRIMARY",
            kind: row.get::<String, _>(6).unwrap_or_default(),
            columns: Vec::new(),
        });
        entry.columns.push(Data::Map(BTreeMap::from([
            (
                "序号".into(),
                row.get::<u64, _>(2)
                    .map(|value| value.saturating_sub(1))
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "名称".into(),
                row.get::<Option<String>, _>(3)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "排序".into(),
                row.get::<Option<String>, _>(4)
                    .flatten()
                    .map_or(Data::Nil, Data::String),
            ),
            (
                "前缀长度".into(),
                row.get::<Option<u64>, _>(5)
                    .flatten()
                    .map_or(Data::Nil, safe_integer_u64),
            ),
        ])));
    }
    Ok(indexes
        .into_iter()
        .map(|(name, info)| {
            Data::Map(BTreeMap::from([
                ("名称".into(), Data::String(name)),
                ("唯一".into(), Data::Bool(info.unique)),
                ("主键".into(), Data::Bool(info.primary)),
                ("种类".into(), Data::String(info.kind)),
                ("有效".into(), Data::Bool(true)),
                ("列".into(), Data::Array(info.columns)),
            ]))
        })
        .collect())
}

struct ForeignKeyInfo {
    target_schema: String,
    target_table: String,
    update_rule: String,
    delete_rule: String,
    columns: Vec<Data>,
}

fn foreign_key_information(
    connection: &mut Conn,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, MyError> {
    let rows: Vec<Row> = connection.exec(
        "SELECT kcu.CONSTRAINT_NAME, kcu.COLUMN_NAME, kcu.REFERENCED_TABLE_SCHEMA, kcu.REFERENCED_TABLE_NAME, kcu.REFERENCED_COLUMN_NAME, kcu.ORDINAL_POSITION, rc.UPDATE_RULE, rc.DELETE_RULE FROM information_schema.KEY_COLUMN_USAGE AS kcu JOIN information_schema.REFERENTIAL_CONSTRAINTS AS rc ON rc.CONSTRAINT_SCHEMA = kcu.CONSTRAINT_SCHEMA AND rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME WHERE kcu.TABLE_SCHEMA = ? AND kcu.TABLE_NAME = ? AND kcu.REFERENCED_TABLE_NAME IS NOT NULL ORDER BY kcu.CONSTRAINT_NAME, kcu.ORDINAL_POSITION",
        (schema, table),
    )?;
    let mut keys = BTreeMap::<String, ForeignKeyInfo>::new();
    for row in rows {
        let name = row.get::<String, _>(0).unwrap_or_default();
        let entry = keys.entry(name).or_insert_with(|| ForeignKeyInfo {
            target_schema: row.get::<String, _>(2).unwrap_or_default(),
            target_table: row.get::<String, _>(3).unwrap_or_default(),
            update_rule: row.get::<String, _>(6).unwrap_or_default(),
            delete_rule: row.get::<String, _>(7).unwrap_or_default(),
            columns: Vec::new(),
        });
        entry.columns.push(Data::Map(BTreeMap::from([
            (
                "序号".into(),
                row.get::<u64, _>(5)
                    .map(|value| value.saturating_sub(1))
                    .map_or(Data::Nil, safe_integer_u64),
            ),
            (
                "列".into(),
                Data::String(row.get::<String, _>(1).unwrap_or_default()),
            ),
            (
                "目标列".into(),
                Data::String(row.get::<String, _>(4).unwrap_or_default()),
            ),
        ])));
    }
    Ok(keys
        .into_iter()
        .map(|(name, info)| {
            Data::Map(BTreeMap::from([
                ("名称".into(), Data::String(name)),
                ("目标模式".into(), Data::String(info.target_schema)),
                ("目标表".into(), Data::String(info.target_table)),
                ("更新规则".into(), Data::String(info.update_rule)),
                ("删除规则".into(), Data::String(info.delete_rule)),
                ("列".into(), Data::Array(info.columns)),
                ("已验证".into(), Data::Bool(true)),
            ]))
        })
        .collect())
}

fn constraint_kind(value: &str) -> &'static str {
    match value {
        "PRIMARY KEY" => "主键",
        "UNIQUE" => "唯一",
        "FOREIGN KEY" => "外键",
        "CHECK" => "检查",
        _ => "其他",
    }
}

fn catalog_operation<F>(resource: &mut ConnectionResource, operation: F) -> Data
where
    F: FnOnce(&mut Conn) -> Result<Data, MyError>,
{
    let Some(connection) = resource.connection.as_mut() else {
        return failure_response("MYSQL_CONNECTION_CLOSED");
    };
    match operation(connection) {
        Ok(value) => value,
        Err(error) => mysql_failure(&error),
    }
}

fn missing_table_structure(schema: &str, table: &str) -> Data {
    Data::Map(BTreeMap::from([
        ("存在".into(), Data::Bool(false)),
        ("模式".into(), Data::String(schema.into())),
        ("名称".into(), Data::String(table.into())),
        ("引擎".into(), Data::Nil),
        ("排序规则".into(), Data::Nil),
        ("注释".into(), Data::Nil),
        ("列".into(), Data::Array(Vec::new())),
        ("主键".into(), Data::Array(Vec::new())),
        ("约束".into(), Data::Array(Vec::new())),
        ("索引".into(), Data::Array(Vec::new())),
        ("外键".into(), Data::Array(Vec::new())),
    ]))
}

fn table_kind(value: &str) -> &'static str {
    if value.eq_ignore_ascii_case("VIEW") {
        "视图"
    } else if value.eq_ignore_ascii_case("SYSTEM VIEW") {
        "系统视图"
    } else {
        "表"
    }
}

fn valid_catalog_name(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.as_bytes().contains(&0)
}

fn bound_parameters(
    statement: &Statement,
    parameters: &[Data],
) -> Result<Vec<MyValue>, &'static str> {
    if usize::from(statement.num_params()) != parameters.len() {
        return Err("MYSQL_PARAMETER_COUNT");
    }
    parameters.iter().map(encode_parameter).collect()
}

fn encode_parameter(value: &Data) -> Result<MyValue, &'static str> {
    Ok(match value {
        Data::Nil => MyValue::NULL,
        Data::Bool(value) => MyValue::Int(i64::from(*value)),
        Data::Integer(value) => MyValue::Int(*value),
        Data::Number(value) if value.is_finite() => MyValue::Double(*value),
        Data::Number(_) => return Err("MYSQL_PARAMETER_NUMBER"),
        Data::String(value) => MyValue::Bytes(value.as_bytes().to_vec()),
        Data::Bytes(value) => MyValue::Bytes(value.clone()),
        Data::Array(_) | Data::Map(_) => MyValue::Bytes(
            serde_json::to_vec(&data_to_json(value)?).map_err(|_| "MYSQL_PARAMETER_JSON")?,
        ),
        Data::Resource(_) => return Err("MYSQL_PARAMETER_TYPE"),
    })
}

fn decode_value(value: &MyValue, column: &mysql::Column) -> Result<Data, NativeFailure> {
    Ok(match value {
        MyValue::NULL => Data::Nil,
        MyValue::Int(value) => safe_integer(*value),
        MyValue::UInt(value) => safe_integer_u64(*value),
        MyValue::Float(value) => safe_float(f64::from(*value)),
        MyValue::Double(value) => safe_float(*value),
        MyValue::Date(year, month, day, hour, minute, second, micros) => Data::String(
            format_mysql_date(*year, *month, *day, *hour, *minute, *second, *micros),
        ),
        MyValue::Time(negative, days, hours, minutes, seconds, micros) => Data::String(
            format_mysql_time(*negative, *days, *hours, *minutes, *seconds, *micros),
        ),
        MyValue::Bytes(value) => decode_bytes(value, column)?,
    })
}

fn decode_bytes(value: &[u8], column: &mysql::Column) -> Result<Data, NativeFailure> {
    use ColumnType::*;
    match column.column_type() {
        MYSQL_TYPE_JSON => serde_json::from_slice(value)
            .map(json_to_data)
            .map_err(|_| NativeFailure::Code("MYSQL_RESULT_JSON")),
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => String::from_utf8(value.to_vec())
            .map(Data::String)
            .map_err(|_| NativeFailure::Code("MYSQL_RESULT_UTF8")),
        MYSQL_TYPE_BIT if value.len() <= 8 => {
            let number = value
                .iter()
                .fold(0_u64, |result, byte| (result << 8) | u64::from(*byte));
            Ok(safe_integer_u64(number))
        }
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB
            if column.character_set() == 63
                || column.flags().contains(ColumnFlags::BINARY_FLAG) =>
        {
            Ok(Data::Bytes(value.to_vec()))
        }
        _ => Ok(String::from_utf8(value.to_vec())
            .map(Data::String)
            .unwrap_or_else(|error| Data::Bytes(error.into_bytes()))),
    }
}

fn mariadb_json_candidate(column: &mysql::Column) -> Option<ColumnSource> {
    use ColumnType::*;
    if !matches!(
        column.column_type(),
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB
    ) || (column.character_set() != 63 && !column.flags().contains(ColumnFlags::BINARY_FLAG))
    {
        return None;
    }
    let source = ColumnSource {
        schema: column.schema_str().into_owned(),
        table: column.org_table_str().into_owned(),
        column: column.org_name_str().into_owned(),
    };
    if source.schema.is_empty() || source.table.is_empty() || source.column.is_empty() {
        None
    } else {
        Some(source)
    }
}

fn decode_mariadb_json_aliases(
    resource: &mut ConnectionResource,
    output: &mut QueryOutput,
) -> Result<(), NativeFailure> {
    if resource.server_flavor != "MariaDB" {
        return Ok(());
    }
    let mut tables = BTreeMap::<(String, String), Vec<(usize, String)>>::new();
    for (index, source) in output.mariadb_json_candidates.iter().enumerate() {
        let Some(source) = source else {
            continue;
        };
        tables
            .entry((source.schema.clone(), source.table.clone()))
            .or_default()
            .push((index, source.column.clone()));
    }
    for (table, candidates) in tables {
        let has_unknown_column = candidates.iter().any(|(_, column)| {
            !resource.mariadb_json_columns.contains_key(&(
                table.0.clone(),
                table.1.clone(),
                column.clone(),
            ))
        });
        if has_unknown_column {
            let connection = resource
                .connection
                .as_mut()
                .ok_or(NativeFailure::Code("MYSQL_CONNECTION_CLOSED"))?;
            let checks: Vec<(String, String)> = connection.exec(
                "SELECT CONSTRAINT_NAME, CHECK_CLAUSE FROM information_schema.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = ? AND TABLE_NAME = ?",
                (&table.0, &table.1),
            )?;
            for (_, column) in &candidates {
                let key = (table.0.clone(), table.1.clone(), column.clone());
                resource.mariadb_json_columns.entry(key).or_insert_with(|| {
                    checks
                        .iter()
                        .any(|(_, clause)| mariadb_json_check_matches(clause, column))
                });
            }
        }
        for (index, source_column) in candidates {
            let key = (table.0.clone(), table.1.clone(), source_column);
            if resource.mariadb_json_columns.get(&key) != Some(&true) {
                continue;
            }
            let result_column = output
                .columns
                .get(index)
                .ok_or(NativeFailure::Code("MYSQL_RESULT_JSON_METADATA"))?;
            for row in &mut output.rows {
                let Data::Map(row) = row else {
                    return Err(NativeFailure::Code("MYSQL_RESULT_TYPE"));
                };
                let Some(value) = row.get_mut(result_column) else {
                    return Err(NativeFailure::Code("MYSQL_RESULT_TYPE"));
                };
                if let Data::Bytes(bytes) = value {
                    *value = serde_json::from_slice(bytes)
                        .map(json_to_data)
                        .map_err(|_| NativeFailure::Code("MYSQL_RESULT_JSON"))?;
                }
            }
            let Some(Data::Map(metadata)) = output.metadata.get_mut(index) else {
                return Err(NativeFailure::Code("MYSQL_RESULT_JSON_METADATA"));
            };
            metadata.insert("类型".into(), Data::String("言据".into()));
            metadata.insert(
                "数据库类型".into(),
                Data::String("MARIADB_JSON_ALIAS".into()),
            );
        }
    }
    Ok(())
}

fn mariadb_json_check_matches(clause: &str, column: &str) -> bool {
    let mut expression = clause.trim();
    while expression.starts_with('(') && expression.ends_with(')') {
        expression = expression[1..expression.len() - 1].trim();
    }
    let Some(open) = expression.find('(') else {
        return false;
    };
    if !expression[..open].trim().eq_ignore_ascii_case("json_valid") || !expression.ends_with(')') {
        return false;
    }
    let identifier = expression[open + 1..expression.len() - 1].trim();
    let identifier = if identifier.starts_with('`') && identifier.ends_with('`') {
        let mut decoded = String::new();
        let mut characters = identifier[1..identifier.len() - 1].chars().peekable();
        while let Some(character) = characters.next() {
            if character == '`' && characters.next_if_eq(&'`').is_none() {
                return false;
            }
            decoded.push(character);
        }
        decoded
    } else {
        identifier.into()
    };
    identifier == column || identifier.eq_ignore_ascii_case(column)
}

fn format_mysql_date(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    micros: u32,
) -> String {
    let base = if hour == 0 && minute == 0 && second == 0 && micros == 0 {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
    };
    if micros == 0 {
        base
    } else {
        format!("{base}.{micros:06}")
    }
}

fn format_mysql_time(
    negative: bool,
    days: u32,
    hours: u8,
    minutes: u8,
    seconds: u8,
    micros: u32,
) -> String {
    let sign = if negative { "-" } else { "" };
    let total_hours = u64::from(days) * 24 + u64::from(hours);
    let base = format!("{sign}{total_hours:02}:{minutes:02}:{seconds:02}");
    if micros == 0 {
        base
    } else {
        format!("{base}.{micros:06}")
    }
}

fn data_to_json(value: &Data) -> Result<JsonValue, &'static str> {
    Ok(match value {
        Data::Nil => JsonValue::Null,
        Data::Bool(value) => JsonValue::Bool(*value),
        Data::Integer(value) => JsonValue::Number((*value).into()),
        Data::Number(value) => serde_json::Number::from_f64(*value)
            .map(JsonValue::Number)
            .ok_or("MYSQL_PARAMETER_JSON")?,
        Data::String(value) => JsonValue::String(value.clone()),
        Data::Array(values) => JsonValue::Array(
            values
                .iter()
                .map(data_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Data::Map(values) => JsonValue::Object(
            values
                .iter()
                .map(|(key, value)| Ok((key.clone(), data_to_json(value)?)))
                .collect::<Result<_, &'static str>>()?,
        ),
        Data::Bytes(_) | Data::Resource(_) => return Err("MYSQL_PARAMETER_JSON"),
    })
}

fn json_to_data(value: JsonValue) -> Data {
    match value {
        JsonValue::Null => Data::Nil,
        JsonValue::Bool(value) => Data::Bool(value),
        JsonValue::Number(value) => value
            .as_i64()
            .map(safe_integer)
            .or_else(|| value.as_u64().map(safe_integer_u64))
            .or_else(|| value.as_f64().map(safe_float))
            .unwrap_or_else(|| Data::String(value.to_string())),
        JsonValue::String(value) => Data::String(value),
        JsonValue::Array(values) => Data::Array(values.into_iter().map(json_to_data).collect()),
        JsonValue::Object(values) => Data::Map(
            values
                .into_iter()
                .map(|(key, value)| (key, json_to_data(value)))
                .collect(),
        ),
    }
}

fn query_response(output: QueryOutput, resource: &ConnectionResource) -> Data {
    let mut response = BTreeMap::new();
    response.insert("成功".into(), Data::Bool(true));
    response.insert(
        "列名".into(),
        Data::Array(output.columns.into_iter().map(Data::String).collect()),
    );
    response.insert("行".into(), Data::Array(output.rows));
    response.insert("影响行数".into(), safe_integer_u64(output.affected_rows));
    response.insert(
        "末插入号".into(),
        output.last_insert_id.map_or(Data::Nil, safe_integer_u64),
    );
    response.insert(
        "元数据".into(),
        Data::Map(native_metadata(resource, output.metadata)),
    );
    Data::Map(response)
}

fn information(resource: &mut ConnectionResource) -> Data {
    let mut info = native_metadata(resource, Vec::new());
    info.insert(
        "服务版本".into(),
        Data::String(resource.server_version.clone()),
    );
    info.insert(
        "服务种类".into(),
        Data::String(resource.server_flavor.clone()),
    );
    info.insert("TLS模式".into(), Data::String(resource.tls_mode.clone()));
    info.insert(
        "TLS已加密".into(),
        Data::Bool(resource.tls_cipher.is_some()),
    );
    info.insert(
        "TLS密码套件".into(),
        resource
            .tls_cipher
            .as_ref()
            .map_or(Data::Nil, |value| Data::String(value.clone())),
    );
    info.insert(
        "TLS版本".into(),
        resource
            .tls_version
            .as_ref()
            .map_or(Data::Nil, |value| Data::String(value.clone())),
    );
    info.insert(
        "连接标识".into(),
        Data::Integer(i64::from(resource.connection_id)),
    );
    let Some(connection) = resource.connection.as_mut() else {
        info.insert("已关闭".into(), Data::Bool(true));
        return Data::Map(info);
    };
    info.insert("已关闭".into(), Data::Bool(false));
    if let Ok(Some((database, charset, time_zone))) = connection
        .query_first::<(Option<String>, String, String), _>(
            "SELECT DATABASE(), @@character_set_connection, @@session.time_zone",
        )
    {
        info.insert(
            "当前数据库".into(),
            database.map_or(Data::Nil, Data::String),
        );
        info.insert("字符集".into(), Data::String(charset));
        info.insert("时区".into(), Data::String(time_zone));
    }
    Data::Map(info)
}

fn native_metadata(resource: &ConnectionResource, columns: Vec<Data>) -> BTreeMap<String, Data> {
    BTreeMap::from([
        ("后端".into(), Data::String("native-mysql".into())),
        ("自动提交".into(), Data::Bool(!resource.transaction_active)),
        ("事务中".into(), Data::Bool(resource.transaction_active)),
        ("连接关闭".into(), Data::Bool(resource.connection.is_none())),
        (
            "服务种类".into(),
            Data::String(resource.server_flavor.clone()),
        ),
        ("列元数据".into(), Data::Array(columns)),
    ])
}

fn column_metadata(index: usize, column: &mysql::Column) -> Data {
    Data::Map(BTreeMap::from([
        ("名称".into(), Data::String(column.name_str().into_owned())),
        ("序号".into(), Data::Integer(index as i64)),
        (
            "类型".into(),
            Data::String(yanxu_type(column.column_type()).into()),
        ),
        (
            "数据库类型".into(),
            Data::String(format!("{:?}", column.column_type())),
        ),
        (
            "可空".into(),
            Data::Bool(!column.flags().contains(ColumnFlags::NOT_NULL_FLAG)),
        ),
        (
            "无符号".into(),
            Data::Bool(column.flags().contains(ColumnFlags::UNSIGNED_FLAG)),
        ),
        (
            "字符集号".into(),
            Data::Integer(i64::from(column.character_set())),
        ),
        (
            "长度".into(),
            Data::Integer(i64::from(column.column_length())),
        ),
    ]))
}

fn yanxu_type(column_type: ColumnType) -> &'static str {
    use ColumnType::*;
    match column_type {
        MYSQL_TYPE_TINY | MYSQL_TYPE_SHORT | MYSQL_TYPE_LONG | MYSQL_TYPE_LONGLONG
        | MYSQL_TYPE_INT24 | MYSQL_TYPE_YEAR | MYSQL_TYPE_BIT => "整数",
        MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE | MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => "小数",
        MYSQL_TYPE_JSON => "言据",
        MYSQL_TYPE_TINY_BLOB
        | MYSQL_TYPE_MEDIUM_BLOB
        | MYSQL_TYPE_LONG_BLOB
        | MYSQL_TYPE_BLOB
        | MYSQL_TYPE_GEOMETRY
        | MYSQL_TYPE_VECTOR => "字节",
        MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE => "日期",
        MYSQL_TYPE_TIME | MYSQL_TYPE_TIME2 => "时间",
        MYSQL_TYPE_TIMESTAMP
        | MYSQL_TYPE_TIMESTAMP2
        | MYSQL_TYPE_DATETIME
        | MYSQL_TYPE_DATETIME2 => "日期时间",
        MYSQL_TYPE_NULL => "空",
        _ => "文字",
    }
}

fn success_response(
    changed: u64,
    last_insert_id: Option<u64>,
    metadata: BTreeMap<String, Data>,
) -> Data {
    Data::Map(BTreeMap::from([
        ("成功".into(), Data::Bool(true)),
        ("行".into(), Data::Array(Vec::new())),
        ("影响行数".into(), safe_integer_u64(changed)),
        (
            "末插入号".into(),
            last_insert_id.map_or(Data::Nil, safe_integer_u64),
        ),
        ("元数据".into(), Data::Map(metadata)),
    ]))
}

fn failure_response(code: &str) -> Data {
    Data::Map(BTreeMap::from([
        ("成功".into(), Data::Bool(false)),
        ("代码".into(), Data::String(code.into())),
        (
            "消息".into(),
            Data::String("MySQL/MariaDB 数据库操作失败".into()),
        ),
        ("行".into(), Data::Array(Vec::new())),
        ("影响行数".into(), Data::Integer(0)),
    ]))
}

fn mysql_failure(error: &MyError) -> Data {
    let mut response = match failure_response(mysql_error_code(error)) {
        Data::Map(response) => response,
        _ => unreachable!(),
    };
    if let MyError::MySqlError(error) = error {
        response.insert("SQLSTATE".into(), Data::String(error.state.clone()));
        response.insert("厂商代码".into(), Data::Integer(i64::from(error.code)));
    }
    Data::Map(response)
}

fn mysql_error_code(error: &MyError) -> &'static str {
    let MyError::MySqlError(error) = error else {
        return if error.is_connectivity_error() {
            "CONNECTION"
        } else {
            "MYSQL_ERROR"
        };
    };
    match error.code {
        1040 => "CONNECTION_LIMIT",
        1044 | 1045 | 1698 => "AUTHENTICATION",
        1048 => "NOT_NULL",
        1049 => "DATABASE_NOT_FOUND",
        1054 => "COLUMN_NOT_FOUND",
        1062 => "UNIQUE",
        1064 => "SYNTAX",
        1146 => "TABLE_NOT_FOUND",
        1205 => "LOCK_NOT_AVAILABLE",
        1213 => "DEADLOCK",
        1290 => "READ_ONLY",
        1317 => "CANCELLED",
        1451 | 1452 => "FOREIGN_KEY",
        3819 | 4025 => "CHECK",
        _ if error.state.starts_with("08") => "CONNECTION",
        _ if error.state.starts_with("23") => "CONSTRAINT",
        _ if error.state.starts_with("28") => "AUTHENTICATION",
        _ if error.state.starts_with("40") => "SERIALIZATION",
        _ if error.state.starts_with("42") => "SQL",
        _ => "MYSQL_ERROR",
    }
}

fn connect_error_code(error: &MyError, tls_requested: bool) -> &'static str {
    match error {
        MyError::TlsError(_) | MyError::DriverError(DriverError::TlsNotSupported) => {
            "MYSQL_CONNECT_TLS"
        }
        MyError::CodecError(error)
            if tls_requested
                && std::error::Error::source(error)
                    .and_then(|source| source.downcast_ref::<io::Error>())
                    .is_some_and(|error| error.kind() == io::ErrorKind::InvalidData) =>
        {
            "MYSQL_CONNECT_TLS"
        }
        _ => mysql_error_code(error),
    }
}

fn native_failure_code(error: NativeFailure) -> &'static str {
    match error {
        NativeFailure::Database(error) => mysql_error_code(&error),
        NativeFailure::Code(code) => code,
    }
}

fn native_failure_response(error: NativeFailure) -> Data {
    match error {
        NativeFailure::Database(error) => mysql_failure(&error),
        NativeFailure::Code(code) => failure_response(code),
    }
}

fn validate_sql_and_parameters(sql: &str, parameters: &[Data]) -> Result<(), &'static str> {
    if sql.trim().is_empty() {
        return Err("MYSQL_SQL_EMPTY");
    }
    if sql.len() > MAX_SQL_BYTES || sql.as_bytes().contains(&0) {
        return Err("MYSQL_SQL_LIMIT");
    }
    if parameters.len() > MAX_PARAMETERS {
        return Err("MYSQL_PARAMETER_LIMIT");
    }
    Ok(())
}

fn normalize_placeholders(sql: &str) -> String {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum State {
        Plain,
        Single,
        Double,
        Identifier,
        LineComment,
        BlockComment,
    }

    let bytes = sql.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut state = State::Plain;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        match state {
            State::Plain => match (byte, next) {
                (b'\'', _) => {
                    state = State::Single;
                    output.push(byte);
                    index += 1;
                }
                (b'"', _) => {
                    state = State::Double;
                    output.push(byte);
                    index += 1;
                }
                (b'`', _) => {
                    state = State::Identifier;
                    output.push(byte);
                    index += 1;
                }
                (b'#', _) => {
                    state = State::LineComment;
                    output.push(byte);
                    index += 1;
                }
                (b'-', Some(b'-'))
                    if bytes
                        .get(index + 2)
                        .is_none_or(|value| value.is_ascii_whitespace()) =>
                {
                    state = State::LineComment;
                    output.extend_from_slice(b"--");
                    index += 2;
                }
                (b'/', Some(b'*')) => {
                    state = State::BlockComment;
                    output.extend_from_slice(b"/*");
                    index += 2;
                }
                (b'%', Some(b's')) => {
                    output.push(b'?');
                    index += 2;
                }
                _ => {
                    output.push(byte);
                    index += 1;
                }
            },
            State::Single | State::Double | State::Identifier => {
                output.push(byte);
                index += 1;
                if byte == b'\\' && index < bytes.len() {
                    output.push(bytes[index]);
                    index += 1;
                    continue;
                }
                let delimiter = match state {
                    State::Single => b'\'',
                    State::Double => b'"',
                    State::Identifier => b'`',
                    _ => unreachable!(),
                };
                if byte == delimiter {
                    if bytes.get(index) == Some(&delimiter) {
                        output.push(delimiter);
                        index += 1;
                    } else {
                        state = State::Plain;
                    }
                }
            }
            State::LineComment => {
                output.push(byte);
                index += 1;
                if byte == b'\n' {
                    state = State::Plain;
                }
            }
            State::BlockComment => {
                output.push(byte);
                index += 1;
                if byte == b'*' && bytes.get(index) == Some(&b'/') {
                    output.push(b'/');
                    index += 1;
                    state = State::Plain;
                }
            }
        }
    }
    String::from_utf8(output).expect("placeholder normalization preserves UTF-8")
}

fn transaction_state_after(sql: &str, current: bool) -> bool {
    let normalized = sql
        .trim()
        .trim_end_matches(';')
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    match normalized.as_slice() {
        [first, ..] if first == "BEGIN" => true,
        [first, second, ..] if first == "START" && second == "TRANSACTION" => true,
        [first, ..] if first == "COMMIT" => false,
        [first, ..]
            if first == "ROLLBACK" && normalized.get(1).is_none_or(|value| value != "TO") =>
        {
            false
        }
        _ => current,
    }
}

fn uses_text_protocol(sql: &str) -> bool {
    if sql.contains('?') {
        return false;
    }
    let normalized = sql
        .trim()
        .trim_end_matches(';')
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    matches!(
        normalized.as_slice(),
        [first, ..] if first == "BEGIN" || first == "COMMIT"
    ) || matches!(
        normalized.as_slice(),
        [first, second, ..]
            if (first == "START" && second == "TRANSACTION")
                || (first == "ROLLBACK" && second == "TO")
                || (first == "RELEASE" && second == "SAVEPOINT")
    ) || matches!(normalized.as_slice(), [first, ..] if first == "ROLLBACK" || first == "SAVEPOINT")
}

fn safe_integer(value: i64) -> Data {
    if value.unsigned_abs() <= MAX_SAFE_INTEGER {
        Data::Integer(value)
    } else {
        Data::String(value.to_string())
    }
}

fn safe_integer_u64(value: u64) -> Data {
    if value <= MAX_SAFE_INTEGER {
        Data::Integer(value as i64)
    } else {
        Data::String(value.to_string())
    }
}

fn safe_float(value: f64) -> Data {
    if value.is_finite() {
        Data::Number(value)
    } else if value.is_nan() {
        Data::String("NaN".into())
    } else if value.is_sign_positive() {
        Data::String("Infinity".into())
    } else {
        Data::String("-Infinity".into())
    }
}

fn parameters(value: &Data) -> Result<&[Data], &'static str> {
    value.as_array().ok_or("MYSQL_ARGUMENT_TYPE")
}

fn require_count(arguments: &[Data], expected: usize) -> Result<(), &'static str> {
    (arguments.len() == expected)
        .then_some(())
        .ok_or("MYSQL_ARGUMENT_COUNT")
}

fn require_range(arguments: &[Data], minimum: usize, maximum: usize) -> Result<(), &'static str> {
    (arguments.len() >= minimum && arguments.len() <= maximum)
        .then_some(())
        .ok_or("MYSQL_ARGUMENT_COUNT")
}

fn timeout_argument(options: Option<&Data>) -> Result<Option<u64>, &'static str> {
    operation_options(options).map(|options| options.timeout)
}

fn operation_options(options: Option<&Data>) -> Result<OperationOptions, &'static str> {
    let Some(options) = options else {
        return Ok(OperationOptions::default());
    };
    if matches!(options, Data::Nil) {
        return Ok(OperationOptions::default());
    }
    let options = options.as_map().ok_or("MYSQL_TIMEOUT_OPTION")?;
    let timeout = match options.get("超时毫秒") {
        None | Some(Data::Nil) => None,
        Some(value) => Some(bounded_integer(value, 0, 604_800_000, "MYSQL_TIMEOUT_OPTION")? as u64),
    };
    let request_id = options
        .get("请求标识")
        .filter(|value| !matches!(value, Data::Nil))
        .map(request_id)
        .transpose()?
        .map(str::to_owned);
    Ok(OperationOptions {
        timeout,
        request_id,
    })
}

fn request_id(value: &Data) -> Result<&str, &'static str> {
    let value = value.as_text().ok_or("MYSQL_REQUEST_ID")?;
    if value.trim().is_empty() || value.len() > 256 || value.as_bytes().contains(&0) {
        return Err("MYSQL_REQUEST_ID");
    }
    Ok(value)
}

fn text(value: &Data) -> Result<&str, &'static str> {
    value.as_text().ok_or("MYSQL_ARGUMENT_TYPE")
}

fn map(value: &Data) -> Result<&BTreeMap<String, Data>, &'static str> {
    value.as_map().ok_or("MYSQL_ARGUMENT_TYPE")
}

fn optional_integer(
    values: &BTreeMap<String, Data>,
    key: &str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, &'static str> {
    match values.get(key) {
        None => Ok(default),
        Some(value) => bounded_integer(value, minimum, maximum, "MYSQL_OPEN_CONFIG"),
    }
}

fn bounded_integer(
    value: &Data,
    minimum: i64,
    maximum: i64,
    code: &'static str,
) -> Result<i64, &'static str> {
    let value = value.as_integer().ok_or(code)?;
    if !(minimum..=maximum).contains(&value) {
        return Err(code);
    }
    Ok(value)
}

fn optional_bool(
    values: &BTreeMap<String, Data>,
    key: &str,
    default: bool,
) -> Result<bool, &'static str> {
    match values.get(key) {
        None => Ok(default),
        Some(Data::Bool(value)) => Ok(*value),
        Some(_) => Err("MYSQL_OPTION_TYPE"),
    }
}

fn optional_text<'a>(
    values: &'a BTreeMap<String, Data>,
    key: &str,
    default: &'a str,
) -> Result<&'a str, &'static str> {
    match values.get(key) {
        None => Ok(default),
        Some(value) => value.as_text().ok_or("MYSQL_OPEN_CONFIG"),
    }
}

fn required_text<'a>(
    values: &'a BTreeMap<String, Data>,
    key: &str,
    maximum: usize,
) -> Result<&'a str, &'static str> {
    let value = values
        .get(key)
        .and_then(Data::as_text)
        .ok_or("MYSQL_OPEN_CONFIG")?;
    if value.trim().is_empty() || value.len() > maximum || !valid_config_text(value) {
        return Err("MYSQL_OPEN_CONFIG");
    }
    Ok(value)
}

fn option_value<'a>(
    values: &'a BTreeMap<String, Data>,
    options: Option<&'a BTreeMap<String, Data>>,
    key: &str,
) -> Option<&'a Data> {
    options
        .and_then(|options| options.get(key))
        .or_else(|| values.get(key))
}

fn valid_config_text(value: &str) -> bool {
    !value.as_bytes().contains(&0)
}

unsafe fn connection_resource_with_handle<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<(u64, &'a mut ConnectionResource), &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("MYSQL_ARGUMENT_COUNT")? else {
        return Err("MYSQL_ARGUMENT_TYPE");
    };
    let resource = unsafe { connection_by_handle(*handle, host) }?;
    Ok((*handle, resource))
}

unsafe fn connection_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a mut ConnectionResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("MYSQL_ARGUMENT_COUNT")? else {
        return Err("MYSQL_ARGUMENT_TYPE");
    };
    unsafe { connection_by_handle(*handle, host) }
}

unsafe fn connection_by_handle<'a>(
    handle: u64,
    host: HostApi,
) -> Result<&'a mut ConnectionResource, &'static str> {
    let getter = host.0.resource_get.ok_or("MYSQL_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("MYSQL_CONNECTION_CLOSED");
    }
    let resource = unsafe { &mut *raw.cast::<ConnectionResource>() };
    if resource.magic != CONNECTION_MAGIC {
        return Err("MYSQL_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn statement_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a StatementResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("MYSQL_ARGUMENT_COUNT")? else {
        return Err("MYSQL_ARGUMENT_TYPE");
    };
    let getter = host.0.resource_get.ok_or("MYSQL_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, *handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("MYSQL_STATEMENT_CLOSED");
    }
    let resource = unsafe { &*raw.cast::<StatementResource>() };
    if resource.magic != STATEMENT_MAGIC {
        return Err("MYSQL_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn cancellation_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a CancellationResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("MYSQL_ARGUMENT_COUNT")? else {
        return Err("MYSQL_ARGUMENT_TYPE");
    };
    let getter = host.0.resource_get.ok_or("MYSQL_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, *handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("MYSQL_CANCELLATION_CLOSED");
    }
    let resource = unsafe { &*raw.cast::<CancellationResource>() };
    if resource.magic != CANCELLATION_MAGIC {
        return Err("MYSQL_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn prepared_context<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<(&'a StatementResource, &'a mut ConnectionResource), &'static str> {
    let statement = unsafe { statement_resource(arguments, host) }?;
    let connection = unsafe { connection_by_handle(statement.parent_connection, host) }?;
    if connection.connection.is_none() {
        return Err("MYSQL_CONNECTION_CLOSED");
    }
    Ok((statement, connection))
}

fn data_size(value: &Data) -> usize {
    match value {
        Data::Nil | Data::Bool(_) | Data::Integer(_) | Data::Number(_) | Data::Resource(_) => 8,
        Data::String(value) => value.len(),
        Data::Bytes(value) => value.len(),
        Data::Array(values) => values.iter().map(data_size).sum(),
        Data::Map(values) => values
            .iter()
            .map(|(key, value)| key.len().saturating_add(data_size(value)))
            .sum(),
    }
}

pub unsafe extern "C" fn drop_connection(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<ConnectionResource>()) };
        resource.magic = 0;
        resource.connection.take();
    }
}

pub unsafe extern "C" fn drop_statement(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<StatementResource>()) };
        resource.magic = 0;
        resource.sql.clear();
    }
}

pub unsafe extern "C" fn drop_cancellation(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<CancellationResource>()) };
        resource.magic = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mysql::MySqlError;

    #[test]
    fn maps_stable_vendor_errors() {
        let unique = MyError::MySqlError(MySqlError {
            state: "23000".into(),
            message: "duplicate".into(),
            code: 1062,
        });
        assert_eq!(mysql_error_code(&unique), "UNIQUE");
        let deadlock = MyError::MySqlError(MySqlError {
            state: "40001".into(),
            message: "deadlock".into(),
            code: 1213,
        });
        assert_eq!(mysql_error_code(&deadlock), "DEADLOCK");
    }

    #[test]
    fn preserves_large_integers_as_text() {
        assert_eq!(
            safe_integer_u64(MAX_SAFE_INTEGER + 1),
            Data::String((MAX_SAFE_INTEGER + 1).to_string())
        );
        assert_eq!(safe_integer_u64(42), Data::Integer(42));
    }

    #[test]
    fn serializes_structured_parameters_without_string_interpolation() {
        let value = Data::Map(BTreeMap::from([(
            "标签".into(),
            Data::Array(vec![Data::String("言序".into()), Data::Integer(1)]),
        )]));
        let MyValue::Bytes(bytes) = encode_parameter(&value).unwrap() else {
            panic!("expected JSON bytes");
        };
        let decoded: JsonValue = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded["标签"][0], "言序");
    }

    #[test]
    fn recognizes_only_mariadb_json_alias_constraints() {
        assert!(mariadb_json_check_matches(
            "json_valid(`profile`)",
            "profile"
        ));
        assert!(mariadb_json_check_matches(
            "( JSON_VALID ( `profile` ) )",
            "profile"
        ));
        assert!(mariadb_json_check_matches(
            "json_valid(`odd``name`)",
            "odd`name"
        ));
        assert!(!mariadb_json_check_matches(
            "json_valid(`profile`) AND 1 = 1",
            "profile"
        ));
        assert!(!mariadb_json_check_matches(
            "json_valid(`payload`)",
            "profile"
        ));
    }

    #[test]
    fn tracks_transaction_controls_only_at_top_level() {
        assert!(transaction_state_after("START TRANSACTION", false));
        assert!(transaction_state_after("ROLLBACK TO SAVEPOINT `a`", true));
        assert!(!transaction_state_after("COMMIT", true));
        assert!(!transaction_state_after("SELECT 'BEGIN'", false));
        assert!(uses_text_protocol("START TRANSACTION"));
        assert!(uses_text_protocol("SAVEPOINT `sp_1`"));
        assert!(!uses_text_protocol("SELECT 1"));
        assert!(!uses_text_protocol("START TRANSACTION ?"));
    }

    #[test]
    fn normalizes_only_executable_percent_placeholders() {
        let sql =
            "SELECT '%s', \"%s\", `%s` FROM t WHERE a = %s AND b = ? -- %s\n/* %s */ AND c = %s";
        assert_eq!(
            normalize_placeholders(sql),
            "SELECT '%s', \"%s\", `%s` FROM t WHERE a = ? AND b = ? -- %s\n/* %s */ AND c = ?"
        );
    }

    #[test]
    fn validates_safe_connection_configuration() {
        let values = BTreeMap::from([
            ("主机".into(), Data::String("127.0.0.1".into())),
            ("端口".into(), Data::Integer(3306)),
            ("数据库".into(), Data::String("yanxu_test".into())),
            ("用户".into(), Data::String("yanxu_test".into())),
            ("密码".into(), Data::String("secret".into())),
            ("TLS".into(), Data::String("禁用".into())),
        ]);
        let settings = parse_open_settings(&values).unwrap();
        assert_eq!(settings.primary.get_tcp_port(), 3306);
        assert!(settings.primary.get_ssl_opts().is_none());
        assert!(!settings.primary.get_prefer_socket());
    }

    #[test]
    fn configures_tls_without_dangerous_overrides() {
        let root_path = PathBuf::from("/tmp/yanxu-mysql-test-ca.pem");
        let mut values = BTreeMap::from([
            (
                "地址".into(),
                Data::String("mysql://user:secret@localhost:3306/test".into()),
            ),
            ("TLS".into(), Data::String("验证完整".into())),
            (
                "选项".into(),
                Data::Map(BTreeMap::from([(
                    "根证书路径".into(),
                    Data::String(root_path.to_string_lossy().into_owned()),
                )])),
            ),
        ]);
        let settings = parse_open_settings(&values).unwrap();
        let ssl = settings.primary.get_ssl_opts().unwrap();
        assert_eq!(ssl.root_cert_path(), Some(root_path.as_path()));
        assert!(!ssl.accept_invalid_certs());
        assert!(!ssl.skip_domain_validation());
        assert!(settings.fallback.is_none());

        values.insert("TLS".into(), Data::String("优先".into()));
        let settings = parse_open_settings(&values).unwrap();
        assert!(settings.primary.get_ssl_opts().is_some());
        assert!(
            settings
                .fallback
                .as_ref()
                .is_some_and(|fallback| fallback.get_ssl_opts().is_none())
        );

        values.insert("TLS".into(), Data::String("跳过验证".into()));
        assert!(matches!(
            parse_open_settings(&values),
            Err("MYSQL_OPEN_TLS")
        ));
    }

    #[test]
    fn coalesces_concurrent_cancellation_requests() {
        let control = Arc::new(OperationControl::new());
        control.begin(Some("request-1")).unwrap();
        assert!(control.active_request_is("request-1"));
        let sent = Arc::new(Mutex::new(0_u8));
        let sent_for_call = Arc::clone(&sent);
        assert!(
            control
                .request_cancel(Some("request-1"), || {
                    *sent_for_call.lock().unwrap() += 1;
                    Ok(())
                })
                .unwrap()
        );
        assert!(
            control
                .request_cancel(Some("request-1"), || panic!("must not send twice"))
                .unwrap()
        );
        assert_eq!(*sent.lock().unwrap(), 1);
        assert_eq!(control.finish().unwrap(), CancelStatus::Sent);
    }

    #[test]
    fn rejects_invalid_inputs_before_network_io() {
        assert_eq!(validate_sql_and_parameters("", &[]), Err("MYSQL_SQL_EMPTY"));
        assert_eq!(
            encode_parameter(&Data::Resource(1)),
            Err("MYSQL_PARAMETER_TYPE")
        );
        assert_eq!(
            request_id(&Data::String(String::new())),
            Err("MYSQL_REQUEST_ID")
        );
    }

    fn service_url(name: &str) -> Option<String> {
        match std::env::var(name) {
            Ok(value) if !value.trim().is_empty() => Some(value),
            _ if std::env::var("CI").is_ok() => panic!("CI must provide {name}"),
            _ => None,
        }
    }

    fn tls_service_configuration(names: [&str; 4]) -> Option<[String; 4]> {
        if names.iter().all(|name| std::env::var_os(name).is_none())
            && std::env::var_os("CI").is_none()
        {
            return None;
        }
        Some(names.map(|name| {
            std::env::var(name)
                .unwrap_or_else(|_| panic!("{name} is required for the TLS integration test"))
        }))
    }

    fn tls_values(address: String, root_path: String, mode: &str) -> BTreeMap<String, Data> {
        BTreeMap::from([
            ("地址".into(), Data::String(address)),
            ("TLS".into(), Data::String(mode.into())),
            (
                "选项".into(),
                Data::Map(BTreeMap::from([
                    ("根证书路径".into(), Data::String(root_path)),
                    ("连接超时毫秒".into(), Data::Integer(2_000)),
                    ("读取超时毫秒".into(), Data::Integer(2_000)),
                    ("写入超时毫秒".into(), Data::Integer(2_000)),
                ])),
            ),
        ])
    }

    fn tls_service_lifecycle(names: [&str; 4], expected_flavor: &str) {
        let Some([address, bad_host_address, root_path, bad_root_path]) =
            tls_service_configuration(names)
        else {
            return;
        };
        let values = tls_values(address.clone(), root_path.clone(), "验证完整");
        let resource = open_connection(&values).unwrap();
        assert_eq!(resource.server_flavor, expected_flavor);
        assert_eq!(resource.tls_mode, "验证完整");
        assert!(resource.tls_cipher.is_some());
        assert!(resource.tls_version.is_some());
        drop(resource);

        let bad_host = tls_values(bad_host_address.clone(), root_path, "验证完整");
        assert_eq!(open_connection(&bad_host).err(), Some("MYSQL_CONNECT_TLS"));

        let bad_root = tls_values(address.clone(), bad_root_path.clone(), "验证完整");
        assert_eq!(open_connection(&bad_root).err(), Some("MYSQL_CONNECT_TLS"));

        let prefer_with_bad_root = tls_values(address, bad_root_path, "优先");
        assert_eq!(
            open_connection(&prefer_with_bad_root).err(),
            Some("MYSQL_CONNECT_TLS")
        );
    }

    fn service_lifecycle(name: &str, expected_flavor: &str) {
        let Some(url) = service_url(name) else {
            return;
        };
        let mut config = BTreeMap::from([
            ("地址".into(), Data::String(url)),
            ("TLS".into(), Data::String("禁用".into())),
        ]);
        let mut resource = open_connection(&config).unwrap();
        assert_eq!(resource.server_flavor, expected_flavor);
        let table = format!("yanxu_driver_core_{}", std::process::id());
        let parent_table = format!("yanxu_driver_parent_{}", std::process::id());
        let quoted = quote_identifier(&table, "TEST").unwrap();
        let quoted_parent = quote_identifier(&parent_table, "TEST").unwrap();
        let _ = execute_sql(
            &mut resource,
            &format!("DROP TABLE IF EXISTS {quoted}"),
            &[],
            None,
            None,
        );
        let _ = execute_sql(
            &mut resource,
            &format!("DROP TABLE IF EXISTS {quoted_parent}"),
            &[],
            None,
            None,
        );
        let parent_created = execute_sql(
            &mut resource,
            &format!(
                "CREATE TABLE {quoted_parent} (id BIGINT PRIMARY KEY, code VARCHAR(32) NOT NULL, UNIQUE KEY uq_parent_code (code)) ENGINE=InnoDB"
            ),
            &[],
            None,
            None,
        );
        assert!(response_success(&parent_created));
        assert!(response_success(&execute_sql(
            &mut resource,
            &format!("INSERT INTO {quoted_parent} (id, code) VALUES (%s, %s)"),
            &[Data::Integer(1), Data::String("parent".into())],
            None,
            None,
        )));
        let created = execute_sql(
            &mut resource,
            &format!(
                "CREATE TABLE {quoted} (id BIGINT PRIMARY KEY AUTO_INCREMENT, parent_id BIGINT NOT NULL, name VARCHAR(64) NOT NULL, score INT NOT NULL, profile JSON NULL, payload LONGBLOB, amount DECIMAL(30, 4), created_at DATETIME(6), CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES {quoted_parent}(id) ON UPDATE CASCADE ON DELETE RESTRICT, CONSTRAINT ck_score CHECK (score >= 0), UNIQUE KEY uq_name_score (name, score), KEY idx_score_name (score, name)) ENGINE=InnoDB"
            ),
            &[],
            None,
            None,
        );
        assert!(response_success(&created));
        let profile = Data::Map(BTreeMap::from([("等级".into(), Data::Integer(10))]));
        let payload = Data::Bytes(br#"{"looks":"json"}"#.to_vec());
        let inserted = execute_sql(
            &mut resource,
            &format!(
                "INSERT INTO {quoted} (parent_id, name, score, profile, payload, amount, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s)"
            ),
            &[
                Data::Integer(1),
                Data::String("子衿'); DROP TABLE x; --".into()),
                Data::Integer(10),
                profile.clone(),
                payload.clone(),
                Data::String("12345678901234567890.1250".into()),
                Data::String("2026-07-17 12:34:56.123456".into()),
            ],
            None,
            None,
        );
        assert!(response_success(&inserted));
        let binary_only = query_sql(
            &mut resource,
            &format!("SELECT payload FROM {quoted} WHERE name = %s"),
            &[Data::String("子衿'); DROP TABLE x; --".into())],
            None,
            None,
        );
        assert_eq!(
            response_rows(&binary_only)[0]
                .as_map()
                .and_then(|row| row.get("payload")),
            Some(&payload)
        );
        let selected = query_sql(
            &mut resource,
            &format!(
                "SELECT id, name, profile, payload, amount, created_at FROM {quoted} WHERE name = %s"
            ),
            &[Data::String("子衿'); DROP TABLE x; --".into())],
            None,
            None,
        );
        assert!(response_success(&selected));
        assert_eq!(response_rows(&selected).len(), 1);
        assert_eq!(
            response_rows(&selected)[0]
                .as_map()
                .and_then(|row| row.get("profile")),
            Some(&profile)
        );
        assert_eq!(
            response_rows(&selected)[0]
                .as_map()
                .and_then(|row| row.get("payload")),
            Some(&payload)
        );
        let prepared = resource
            .connection
            .as_mut()
            .unwrap()
            .prep(normalize_placeholders(&format!(
                "SELECT name FROM {quoted} WHERE id = %s"
            )))
            .unwrap();
        let prepared = StatementResource {
            magic: STATEMENT_MAGIC,
            statement: prepared,
            sql: format!("SELECT name FROM {quoted} WHERE id = %s"),
            parent_connection: 0,
        };
        for _ in 0..2 {
            let selected =
                query_prepared(&mut resource, &prepared, &[Data::Integer(1)], None, None);
            assert!(response_success(&selected));
            assert_eq!(response_rows(&selected).len(), 1);
        }
        let database = resource
            .connection
            .as_mut()
            .unwrap()
            .query_first::<String, _>("SELECT DATABASE()")
            .unwrap()
            .unwrap();
        let structure = table_structure(&mut resource, &database, &table);
        assert_eq!(
            structure.as_map().and_then(|value| value.get("存在")),
            Some(&Data::Bool(true))
        );
        let structure = structure.as_map().unwrap();
        assert!(
            structure
                .get("列")
                .and_then(Data::as_array)
                .is_some_and(|values| values.len() == 8)
        );
        assert!(
            structure
                .get("约束")
                .and_then(Data::as_array)
                .is_some_and(|values| values.len() >= 4)
        );
        assert!(
            structure
                .get("索引")
                .and_then(Data::as_array)
                .is_some_and(|values| values.len() >= 4)
        );
        assert!(
            structure
                .get("外键")
                .and_then(Data::as_array)
                .is_some_and(|values| values.len() == 1)
        );
        let timeout = query_sql(
            &mut resource,
            "SELECT SLEEP(?) AS waited",
            &[Data::Integer(2)],
            Some(100),
            Some("timeout-check"),
        );
        assert_eq!(response_code(&timeout), Some("TIMEOUT"));
        assert!(response_success(&ping(&mut resource)));
        let begun = begin_transaction(&mut resource, &BTreeMap::new());
        assert!(response_success(&begun));
        let changed = execute_sql(
            &mut resource,
            &format!("UPDATE {quoted} SET name = %s WHERE id = %s"),
            &[Data::String("回滚".into()), Data::Integer(1)],
            None,
            None,
        );
        assert!(response_success(&changed));
        assert!(response_success(&savepoint_control(
            &mut resource,
            Operation::Savepoint,
            "检查点"
        )));
        assert!(response_success(&finish_transaction(
            &mut resource,
            Operation::Rollback
        )));
        let dropped = execute_sql(
            &mut resource,
            &format!("DROP TABLE {quoted}"),
            &[],
            None,
            None,
        );
        assert!(response_success(&dropped));
        let parent_dropped = execute_sql(
            &mut resource,
            &format!("DROP TABLE {quoted_parent}"),
            &[],
            None,
            None,
        );
        assert!(response_success(&parent_dropped));
        config.clear();
    }

    fn response_success(value: &Data) -> bool {
        value.as_map().and_then(|value| value.get("成功")) == Some(&Data::Bool(true))
    }

    fn response_rows(value: &Data) -> &[Data] {
        value
            .as_map()
            .and_then(|value| value.get("行"))
            .and_then(Data::as_array)
            .unwrap_or(&[])
    }

    fn response_code(value: &Data) -> Option<&str> {
        value
            .as_map()
            .and_then(|value| value.get("代码"))
            .and_then(Data::as_text)
    }

    #[test]
    fn real_mysql_lifecycle_when_configured() {
        service_lifecycle("YANXU_MYSQL_TEST_URL", "MySQL");
    }

    #[test]
    fn real_mariadb_lifecycle_when_configured() {
        service_lifecycle("YANXU_MARIADB_TEST_URL", "MariaDB");
    }

    #[test]
    fn real_mysql_tls_when_configured() {
        tls_service_lifecycle(
            [
                "YANXU_MYSQL_TLS_TEST_URL",
                "YANXU_MYSQL_TLS_BAD_HOST_URL",
                "YANXU_MYSQL_TLS_ROOT_PATH",
                "YANXU_MYSQL_TLS_BAD_ROOT_PATH",
            ],
            "MySQL",
        );
    }

    #[test]
    fn real_mariadb_tls_when_configured() {
        tls_service_lifecycle(
            [
                "YANXU_MARIADB_TLS_TEST_URL",
                "YANXU_MARIADB_TLS_BAD_HOST_URL",
                "YANXU_MARIADB_TLS_ROOT_PATH",
                "YANXU_MARIADB_TLS_BAD_ROOT_PATH",
            ],
            "MariaDB",
        );
    }
}
