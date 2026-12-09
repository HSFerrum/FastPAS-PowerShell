param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidatePattern('^\d{8}_\d{6}_\d{3}_[a-f0-9]{8}$')][string]$RunId,
    [Parameter(Mandatory)][Collections.IDictionary]$Tables
)

$schema = "evd_$RunId"
$sql = [Collections.Generic.List[string]]::new()
$sql.Add(@"
-- Run in the destination database on SQL Server 2017 or later.
-- Set this to the export folder as seen by the SQL Server service.
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @ImportFolder nvarchar(4000) = N'<SQL Server readable export folder>';
IF @ImportFolder = N'<SQL Server readable export folder>'
    THROW 50000, 'Set @ImportFolder before loading this export.', 1;
IF RIGHT(@ImportFolder, 1) NOT IN (N'\', N'/')
    SET @ImportFolder += N'\';
DECLARE @Command nvarchar(max);
DECLARE @CsvPath nvarchar(max);

BEGIN TRY
    BEGIN TRANSACTION;
    IF SCHEMA_ID(N'$schema') IS NOT NULL
        THROW 50001, 'This export has already been loaded.', 1;
    EXEC(N'CREATE SCHEMA [$schema]');
"@)
foreach ($name in $Tables.Keys) {
    $table = $Tables[$name]
    $target = "[$schema].[$name]"
    $definitions = @($table.Columns | ForEach-Object { "[$_] nvarchar(max) NULL" }) -join ', '
    $sql.Add("    CREATE TABLE $target ($definitions);")
    if ($table.Count -eq 0) { continue }
    $sql.Add(@"
    SET @CsvPath = @ImportFolder + N'$name.csv';
    SET @Command = N'BULK INSERT $target FROM ''' + REPLACE(@CsvPath, N'''', N'''''') +
        N''' WITH (FORMAT = ''CSV'', FIRSTROW = 2, CODEPAGE = ''65001'', ROWTERMINATOR = ''0x0a'');';
    EXEC sp_executesql @Command;
    IF (SELECT COUNT_BIG(*) FROM $target) <> $($table.Count)
        THROW 50002, 'CSV row count mismatch in $name.', 1;
"@)
}
$sql.Add(@"
    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    THROW;
END CATCH;
"@)
[IO.File]::WriteAllLines($Path, $sql, [Text.UTF8Encoding]::new($false))
