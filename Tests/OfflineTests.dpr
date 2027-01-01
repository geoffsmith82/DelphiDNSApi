program OfflineTests;

// Tests that need no account and no internet. Exit code 1 when one fails.

{$APPTYPE CONSOLE}
{$STRONGLINKTYPES ON}

uses
  System.SysUtils,
  DUnitX.TestFramework,
  DUnitX.Loggers.Console,
  DNS.Base in '..\Source\DNS.Base.pas',
  DNS.Azure in '..\Source\DNS.Azure.pas',
  DNS.Bunny in '..\Source\DNS.Bunny.pas',
  DNS.Cloudflare in '..\Source\DNS.Cloudflare.pas',
  DNS.DigitalOcean in '..\Source\DNS.DigitalOcean.pas',
  DNS.Google in '..\Source\DNS.Google.pas',
  DNS.Route53 in '..\Source\DNS.Route53.pas',
  DNS.Ubiquiti in '..\Source\DNS.Ubiquiti.pas',
  DNS.Vultr in '..\Source\DNS.Vultr.pas',
  ApiKeyStore in '..\Libs\ApiKeyStore\ApiKeyStore.pas',
  ApiKeyStore.Windows in '..\Libs\ApiKeyStore\ApiKeyStore.Windows.pas',
  ACME.Client.SecureFiles in '..\Demos\ACMEConsole\ACME.Client.SecureFiles.pas',
  Test.Offline.Server in 'Test.Offline.Server.pas',
  Test.Offline.RecordSets in 'Test.Offline.RecordSets.pas',
  Test.Offline.Secrets in 'Test.Offline.Secrets.pas';

var
  Runner: ITestRunner;
begin
  ExitCode := 1;
  try
    Runner := TDUnitX.CreateRunner;
    Runner.UseRTTI := True;
    Runner.FailsOnNoAsserts := True;
    Runner.AddLogger(TDUnitXConsoleLogger.Create(True));
    if Runner.Execute.AllPassed then
      ExitCode := 0;
  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
end.
