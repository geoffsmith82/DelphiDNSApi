unit Cert.Obtain;

// A CERTIFICATE FOR A SERVER, from beginning to end: the names are proved with records at the
// company that keeps their domain's DNS (Cert.DnsHost), a new key is made, and what comes back
// is the PKCS#12 file that libio reads. When to renew is here too; doing it is the server's.
//
// Obtain blocks for minutes: it is for a thread of its own. Stop, from any thread, ends it.

interface

uses
  System.SysUtils, System.SyncObjs, Cert.Acme, Cert.DnsHost;

type
  TCertSettings = record
    Directory: string;          // the authority's; LetsEncrypt
    Company, Key: string;       // one of DnsHostCompanies, and the access key made there
    AccountFile: string;        // the key of the account with the authority; made when there is none
    SeenMs: Integer;            // how long the records may take to show
    // For tests: the DNS company's API, name servers instead of the system's, and the port of a domain's own.
    CompanyUrl: string;
    DnsServers: TArray<string>;
    DnsPort: Integer;
    class function Default: TCertSettings; static;
  end;

  TCertificateOrder = class
  strict private
    FSettings: TCertSettings;
    FSay: TAcmeSay;
    FLock: TCriticalSection;
    FAcme: TAcme;
    FStopped: Boolean;
    procedure Say(const AText: string);
    procedure WaitSeen(const AZone: string; const ARecords: TArray<TAcmeRecord>);
    procedure Hold(AAcme: TAcme);
  public
    constructor Create(const ASettings: TCertSettings; const ASay: TAcmeSay = nil);
    destructor Destroy; override;
    // The certificate, those between it and the root, and its key; no password. Making an account agrees
    // to the authority's terms: ask the person first.
    function Obtain(const ANames: TArray<string>): TBytes;
    procedure Stop;
  end;

// What a PKCS#12 file without a password is good for.
function CertIsValid(const APfx: TBytes; const AName: string; ANowUtc: TDateTime): Boolean;
// Not valid, or a third of its time or less is left.
function CertIsDue(const APfx: TBytes; const AName: string; ANowUtc: TDateTime): Boolean;
// The old file stays until the new one is whole. On Linux only its owner can read it; on Windows whoever
// can read the folder.
procedure CertSave(const AFile: string; const AData: TBytes);

implementation

uses
  System.Classes, System.Generics.Collections, System.IOUtils, System.StrUtils,
  LibIO.Core, Crypto.Pkcs1, Crypto.Pkcs12, Crypto.X509, Cert.DnsLookup;

class function TCertSettings.Default: TCertSettings;
begin
  Result := System.Default(TCertSettings);
  Result.Directory := LetsEncrypt;
  Result.SeenMs := 15 * 60 * 1000;
  Result.DnsPort := 53;
end;

function InfoOf(const APfx: TBytes): TX509Info;
begin
  Result := ParseX509(ReadPkcs12(APfx, '').Certificates[0].Data);
end;

function CertIsValid(const APfx: TBytes; const AName: string; ANowUtc: TDateTime): Boolean;
var
  Info: TX509Info;
begin
  Info := InfoOf(APfx);
  Result := MatchText(AName, Info.DnsNames) and (ANowUtc >= Info.NotBefore) and (ANowUtc < Info.NotAfter);
end;

function CertIsDue(const APfx: TBytes; const AName: string; ANowUtc: TDateTime): Boolean;
var
  Info: TX509Info;
begin
  Info := InfoOf(APfx);
  Result := not CertIsValid(APfx, AName, ANowUtc) or (ANowUtc >= Info.NotAfter - (Info.NotAfter - Info.NotBefore) / 3);
end;

procedure CertSave(const AFile: string; const AData: TBytes);
begin
{$IFDEF MSWINDOWS}
  TFile.WriteAllBytes(AFile + '.new', AData);
  if FileExists(AFile) then
    TFile.Delete(AFile);
{$ELSE}
  // Closed to others before there is anything in it.
  TFile.WriteAllBytes(AFile + '.new', nil);
  TFile.SetAttributes(AFile + '.new', [TFileAttribute.faOwnerRead, TFileAttribute.faOwnerWrite]);
  TFile.WriteAllBytes(AFile + '.new', AData);
{$ENDIF}
  // On Linux it takes the place of the old one at once.
  if not RenameFile(AFile + '.new', AFile) then
    raise EInOutError.Create('Cannot write ' + AFile);
end;

constructor TCertificateOrder.Create(const ASettings: TCertSettings; const ASay: TAcmeSay);
begin
  inherited Create;
  FSettings := ASettings;
  FSay := ASay;
  FLock := TCriticalSection.Create;
end;

destructor TCertificateOrder.Destroy;
begin
  FLock.Free;
  inherited;
end;

procedure TCertificateOrder.Say(const AText: string);
begin
  if Assigned(FSay) then
    FSay(AText);
end;

procedure TCertificateOrder.Hold(AAcme: TAcme);
begin
  FLock.Enter;
  try
    FAcme := AAcme;
    if FStopped and (FAcme <> nil) then
      FAcme.Stop;
  finally
    FLock.Leave;
  end;
end;

procedure TCertificateOrder.Stop;
begin
  FLock.Enter;
  try
    FStopped := True;
    if FAcme <> nil then
      FAcme.Stop;
  finally
    FLock.Leave;
  end;
end;

// Until every name server of the domain that answers has every record: the authority asks
// any of them. Not the system's, which would remember that there was none.
procedure TCertificateOrder.WaitSeen(const AZone: string; const ARecords: TArray<TAcmeRecord>);
var
  Loop: TIOLoop;
  Dns: TDnsLookup;
  Servers: TObjectList<TDnsLookup>;
  Host, Address: string;
  Until_: UInt64;

  function Ask(ADns: TDnsLookup; const AName: string; AKind: TDnsKind): TDnsAnswer;
  var
    Answer: TDnsAnswer;
    Done: Boolean;
  begin
    Done := False;
    ADns.Ask(AName, AKind,
      procedure(const AAnswer: TDnsAnswer)
      begin
        Answer := AAnswer;
        Done := True;
      end);
    while not Done do
      Loop.Poll(50);
    Result := Answer;
  end;

  function AllSeen: Boolean;
  var
    Server: TDnsLookup;
    Wanted: TAcmeRecord;
    Answer: TDnsAnswer;
    Answered: Integer;
  begin
    Answered := 0;
    for Server in Servers do
      for Wanted in ARecords do
      begin
        FAcme.Pause(0);
        Answer := Ask(Server, Wanted.Name, TDnsKind.TXT);
        if Answer.Failure <> '' then
          Continue;
        Inc(Answered);
        if not MatchStr(Wanted.Value, DnsTexts(Answer, TDnsKind.TXT)) then
          Exit(False);
      end;
    Result := Answered >= Length(ARecords);
  end;

begin
  Say('Waiting until the DNS records can be seen');
  Until_ := IONowMs + UInt64(FSettings.SeenMs);
  Loop := TIOLoop.Create;
  Dns := nil;
  Servers := TObjectList<TDnsLookup>.Create;
  try
    Dns := TDnsLookup.Create(Loop, FSettings.DnsServers);
    for Host in DnsTexts(Ask(Dns, AZone, TDnsKind.NS), TDnsKind.NS) do
    begin
      if Servers.Count >= 6 then
        Break;
      for Address in DnsTexts(Ask(Dns, Host, TDnsKind.A), TDnsKind.A) do
        Servers.Add(TDnsLookup.Create(Loop, [Address + ':' + FSettings.DnsPort.ToString], 3000));
    end;
    if Servers.Count = 0 then
      raise EAcme.CreateFmt('The name servers of %s cannot be found', [AZone]);
    while not AllSeen do
    begin
      if IONowMs > Until_ then
        raise EAcme.CreateFmt('The DNS records were set, but the name servers of %s do not show them', [AZone]);
      FAcme.Pause(3000);
    end;
  finally
    Servers.Free;
    Dns.Free;
    Loop.Free;
  end;
end;

function TCertificateOrder.Obtain(const ANames: TArray<string>): TBytes;
var
  Host: TDnsHost;
  Acme: TAcme;
  Account, Key: TRsaKey;
  Zones: TArray<string>;
  Name, Zone: string;
begin
  Say('Asking ' + FSettings.Company);
  Host := TDnsHost.Create(FSettings.Company, FSettings.Key, FSettings.CompanyUrl);
  try
    for Name in ANames do
    begin
      Zone := Host.ZoneOf(Name);
      if not MatchStr(Zone, Zones) then
        Zones := Zones + [Zone];
    end;
    if FileExists(FSettings.AccountFile) then
      Account := CertRsaFromPem(TFile.ReadAllText(FSettings.AccountFile))
    else
    begin
      Account := CertNewRsaKey;
      CertSave(FSettings.AccountFile, TEncoding.ASCII.GetBytes(CertRsaPem(Account)));
    end;
    Key := CertNewRsaKey;
    Acme := TAcme.Create(FSettings.Directory, Account, FSay);
    try
      Hold(Acme);
      Result := CertPfx(Key, Acme.Obtain(ANames, Key,
        procedure(const ARecords: TArray<TAcmeRecord>)
        var
          One: TAcmeRecord;
          Zone: string;
          Theirs: TArray<TAcmeRecord>;
        begin
          Say('Setting the DNS records');
          for One in ARecords do
            Host.PutText(One.Name, One.Value);
          for Zone in Zones do
          begin
            Theirs := nil;
            for One in ARecords do
              if Host.ZoneOf(One.Name) = Zone then
                Theirs := Theirs + [One];
            if Theirs <> nil then
              WaitSeen(Zone, Theirs);
          end;
        end));
    finally
      Hold(nil);
      Acme.Free;
      Host.Clear;
    end;
  finally
    Host.Free;
  end;
end;

end.
