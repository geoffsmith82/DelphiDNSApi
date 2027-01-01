unit Test.Offline.RecordSets;

interface

uses
  DUnitX.TestFramework, System.SysUtils, System.Generics.Collections, DNS.Base, Test.Offline.Server;

type
  // The same for each provider that keeps record sets
  TRecordSetTests = class abstract
  protected
    FDns: TFakeDns;
    FClient: TBaseDNSProvider;
    function MakeClient: TBaseDNSProvider; virtual; abstract;
    // A value as this provider's API has it
    function Raw(const AType, AText: string): string; virtual;
    procedure Given(const AName, AType: string; const ATexts: TArray<string>);
    procedure Expect(const AName, AType: string; const ATexts: TArray<string>; const AMessage: string = '');
    function NewRecord(const AName: string; AType: TDNSRecordType; const AValue: string; const AId: string = ''): TDNSRecord;
    function Listed(AType: TDNSRecordType; const AValue: string): TDNSRecord;
    procedure Add(const AName: string; AType: TDNSRecordType; const AValue: string);
  public
    [Setup] procedure Setup;
    [TearDown] procedure TearDown;
    [Test] procedure Create_Adds_To_The_Set;
    [Test] procedure Create_Of_The_Same_Changes_Nothing;
    [Test] procedure Create_Of_A_Second_CName_Is_Refused;
    [Test] procedure Update_Changes_One_Value;
    [Test] procedure Update_To_Another_Name_Keeps_The_Others;
    [Test] procedure Delete_Takes_One_Value;
    [Test] procedure Delete_Of_The_Last_Takes_The_Set;
    [Test] procedure Delete_By_Name_Only_Is_Refused_When_Unclear;
    [Test] procedure Delete_Of_An_Old_Id_Is_Refused;
    [Test] procedure Alias_Is_Not_Changed;
    [Test] procedure Unknown_Types_Are_Not_Listed_As_A;
    [Test] procedure Special_Characters_Survive;
    [Test] procedure Srv_Survives;
    [Test] procedure Create_Update_Delete_With_The_Same_Object;
    [Test] procedure Bad_Names_Are_Refused;
  end;

  [TestFixture]
  TRoute53SetTests = class(TRecordSetTests)
  protected
    function MakeClient: TBaseDNSProvider; override;
  public
    [Test] procedure All_Pages_Are_Read;
    [Test] procedure Wildcard_Is_Found;
    [Test] procedure Apex_NS_Is_Not_Deleted_To_Be_Changed;
  end;

  [TestFixture]
  TGoogleSetTests = class(TRecordSetTests)
  protected
    function MakeClient: TBaseDNSProvider; override;
  public
    [Test] procedure All_Pages_Are_Read;
  end;

  [TestFixture]
  TAzureSetTests = class(TRecordSetTests)
  protected
    function MakeClient: TBaseDNSProvider; override;
    function Raw(const AType, AText: string): string; override;
  public
    [Test] procedure Old_Id_Of_The_Api_Works;
  end;

  [TestFixture]
  TPathTests = class
  public
    [Test] procedure Empty_Or_Foreign_Ids_Send_Nothing;
    [Test] procedure Bunny_Reads_The_Kinds;
    [Test] procedure Ubiquiti_Wants_Https;
  end;

implementation

uses
  DNS.Route53, DNS.Google, DNS.Azure, DNS.Vultr, DNS.DigitalOcean, DNS.Cloudflare, DNS.Bunny, DNS.Ubiquiti;

type
  TRoute53 = class(TRoute53DNSProvider)
    procedure GoTo_(const AUrl: string);
  end;

  TGoogle = class(TGoogleDNSProvider)
    procedure GoTo_(const AUrl: string);
  end;

  TAzure = class(TAzureDNSProvider)
  protected
    function GetAccessToken: string; override;
  public
    procedure GoTo_(const AUrl: string);
  end;

  TBunny = class(TBunnyDNSProvider)
    procedure GoTo_(const AUrl: string);
  end;

procedure TBunny.GoTo_(const AUrl: string);
begin
  FRestClient.BaseURL := AUrl;
end;

procedure TRoute53.GoTo_(const AUrl: string);
begin
  FRestClient.BaseURL := AUrl;
end;

procedure TGoogle.GoTo_(const AUrl: string);
begin
  FRestClient.BaseURL := AUrl;
end;

procedure TAzure.GoTo_(const AUrl: string);
begin
  FRestClient.BaseURL := AUrl;
end;

function TAzure.GetAccessToken: string;
begin
  Result := 'test';
end;

{ TRecordSetTests }

procedure TRecordSetTests.Setup;
begin
  FDns := TFakeDns.Create;
  FClient := MakeClient;
end;

procedure TRecordSetTests.TearDown;
begin
  FreeAndNil(FClient);
  FreeAndNil(FDns);
end;

function TRecordSetTests.Raw(const AType, AText: string): string;
begin
  Result := AText;
  if AType = 'TXT' then
    Result := '"' + AText + '"';
end;

procedure TRecordSetTests.Given(const AName, AType: string; const ATexts: TArray<string>);
var
  Text: string;
  Values: TArray<string>;
begin
  for Text in ATexts do
    Values := Values + [Raw(AType, Text)];
  FDns.Put(AName, AType, Values);
end;

procedure TRecordSetTests.Expect(const AName, AType: string; const ATexts: TArray<string>; const AMessage: string);
var
  Text: string;
  Values: TArray<string>;
begin
  for Text in ATexts do
    Values := Values + [Raw(AType, Text)];
  TArray.Sort<string>(Values);
  Assert.AreEqual(string.Join(' | ', Values), FDns.Show(AName, AType), False, AMessage);
end;

function TRecordSetTests.NewRecord(const AName: string; AType: TDNSRecordType; const AValue, AId: string): TDNSRecord;
begin
  Result := TDNSRecord.Create;
  Result.Name := AName;
  Result.RecordType := AType;
  Result.Value := AValue;
  Result.Id := AId;
  Result.TTL := 300;
end;

function TRecordSetTests.Listed(AType: TDNSRecordType; const AValue: string): TDNSRecord;
var
  List: TObjectList<TDNSRecord>;
  One: TDNSRecord;
begin
  Result := nil;
  List := FClient.ListRecords('example.com', AType);
  try
    for One in List do
      if (One.RecordType = AType) and (One.Value = AValue) then
        Exit(One.Clone);
  finally
    List.Free;
  end;
  Assert.Fail('Not listed: ' + AValue);
end;

procedure TRecordSetTests.Add(const AName: string; AType: TDNSRecordType; const AValue: string);
var
  One: TDNSRecord;
begin
  One := NewRecord(AName, AType, AValue);
  try
    FClient.CreateRecord('example.com', One).Free;
  finally
    One.Free;
  end;
end;

procedure TRecordSetTests.Create_Adds_To_The_Set;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  Add('www', drtA, '2.2.2.2');
  Add('_acme-challenge', drtTXT, 'one');
  Add('_acme-challenge', drtTXT, 'two');
  Expect('www.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
  Expect('_acme-challenge.example.com', 'TXT', ['one', 'two']);
end;

procedure TRecordSetTests.Create_Of_The_Same_Changes_Nothing;
begin
  Given('www.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
  Add('www', drtA, '2.2.2.2');
  Expect('www.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
end;

procedure TRecordSetTests.Create_Of_A_Second_CName_Is_Refused;
begin
  Add('alias', drtCNAME, 'one.example.net');
  Assert.WillRaise(
    procedure
    begin
      Add('alias', drtCNAME, 'two.example.net');
    end, EDNSException);
  Assert.Contains(FDns.Show('alias.example.com', 'CNAME'), 'one.example.net');
end;

procedure TRecordSetTests.Update_Changes_One_Value;
var
  One: TDNSRecord;
begin
  Given('www.example.com', 'A', ['1.1.1.1', '2.2.2.2', '3.3.3.3']);
  One := Listed(drtA, '2.2.2.2');
  try
    One.Value := '9.9.9.9';
    Assert.IsTrue(FClient.UpdateRecord('example.com', One));
  finally
    One.Free;
  end;
  Expect('www.example.com', 'A', ['1.1.1.1', '9.9.9.9', '3.3.3.3']);
end;

procedure TRecordSetTests.Update_To_Another_Name_Keeps_The_Others;
var
  One: TDNSRecord;
begin
  Given('www.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
  Given('web.example.com', 'A', ['7.7.7.7']);
  One := Listed(drtA, '2.2.2.2');
  try
    One.Name := 'web';
    FClient.UpdateRecord('example.com', One);
  finally
    One.Free;
  end;
  Expect('www.example.com', 'A', ['1.1.1.1']);
  Expect('web.example.com', 'A', ['7.7.7.7', '2.2.2.2']);
end;

procedure TRecordSetTests.Delete_Takes_One_Value;
var
  One: TDNSRecord;
begin
  Given('www.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
  Given('www.example.com', 'TXT', ['keep']);
  One := Listed(drtA, '1.1.1.1');
  try
    FClient.DeleteRecord('example.com', One.Id);
  finally
    One.Free;
  end;
  Expect('www.example.com', 'A', ['2.2.2.2']);
  Expect('www.example.com', 'TXT', ['keep']);
end;

procedure TRecordSetTests.Delete_Of_The_Last_Takes_The_Set;
var
  One: TDNSRecord;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  Given('www.example.com', 'TXT', ['keep']);
  One := Listed(drtTXT, 'keep');
  try
    FClient.DeleteRecord('example.com', One.Id);
  finally
    One.Free;
  end;
  Assert.AreEqual('-', FDns.Show('www.example.com', 'TXT'));
  Expect('www.example.com', 'A', ['1.1.1.1']);
end;

procedure TRecordSetTests.Delete_By_Name_Only_Is_Refused_When_Unclear;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  Given('www.example.com', 'TXT', ['keep']);
  Given('two.example.com', 'A', ['1.1.1.1', '2.2.2.2']);
  Given('one.example.com', 'A', ['5.5.5.5']);
  Assert.WillRaise(
    procedure
    begin
      FClient.DeleteRecord('example.com', 'www.example.com');
    end, EDNSException);
  Assert.WillRaise(
    procedure
    begin
      FClient.DeleteRecord('example.com', 'A/two');
    end, EDNSException);
  Assert.WillRaise(
    procedure
    begin
      FClient.DeleteRecord('example.com', '');
    end, EDNSException);
  Assert.AreEqual(4, FDns.Sets.Count);

  // As in older versions, when there is only one that it can mean
  FClient.DeleteRecord('example.com', 'one.example.com');
  Assert.AreEqual('-', FDns.Show('one.example.com', 'A'));
end;

procedure TRecordSetTests.Delete_Of_An_Old_Id_Is_Refused;
var
  One: TDNSRecord;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  One := Listed(drtA, '1.1.1.1');
  try
    Given('www.example.com', 'A', ['8.8.8.8']);
    Assert.WillRaise(
      procedure
      begin
        FClient.DeleteRecord('example.com', One.Id);
      end, EDNSRecordNotFound);
  finally
    One.Free;
  end;
  Expect('www.example.com', 'A', ['8.8.8.8']);
end;

procedure TRecordSetTests.Alias_Is_Not_Changed;
begin
  FDns.Put('www.example.com', 'A', nil, 0, True);
  Assert.WillRaise(
    procedure
    begin
      Add('www', drtA, '2.2.2.2');
    end, EDNSException);
  Assert.IsTrue(FDns.Find('www.example.com', 'A').Special);
  Assert.AreEqual(1, FDns.Sets.Count);
end;

procedure TRecordSetTests.Unknown_Types_Are_Not_Listed_As_A;
var
  List: TObjectList<TDNSRecord>;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  Given('www.example.com', 'HTTPS', []);
  List := FClient.ListRecords('example.com');
  try
    Assert.AreEqual(1, Integer(List.Count));
  finally
    List.Free;
  end;
end;

procedure TRecordSetTests.Special_Characters_Survive;
const
  Text = 'a<b>&"c\d</Value></ResourceRecord>';
var
  One: TDNSRecord;
begin
  Add('txt', drtTXT, Text);
  One := Listed(drtTXT, Text);
  try
    FClient.DeleteRecord('example.com', One.Id);
  finally
    One.Free;
  end;
  Assert.AreEqual(0, FDns.Sets.Count);
end;

procedure TRecordSetTests.Srv_Survives;
var
  One: TDNSRecord;
begin
  One := NewRecord('_sip._tcp', drtSRV, 'sip.example.net');
  try
    One.Priority := 1;
    One.Weight := 2;
    One.Port := 5060;
    FClient.CreateRecord('example.com', One).Free;
  finally
    One.Free;
  end;
  One := Listed(drtSRV, 'sip.example.net');
  try
    Assert.AreEqual('1 2 5060', Format('%d %d %d', [One.Priority, One.Weight, One.Port]));
  finally
    One.Free;
  end;
end;

// What the tests with real accounts do
procedure TRecordSetTests.Create_Update_Delete_With_The_Same_Object;
var
  One, Made: TDNSRecord;
begin
  One := NewRecord('@', drtMX, 'mail.example.net.');
  Made := nil;
  try
    Made := FClient.CreateRecord('example.com', One);
    Made.Value := 'mx.example.net.';
    Made.TTL := 600;
    FClient.UpdateRecord('example.com', Made);
    Assert.AreEqual(600, FDns.Find('example.com', 'MX').TTL);
    FClient.DeleteRecord('example.com', Made.Id);
    Assert.AreEqual(0, FDns.Sets.Count);
  finally
    Made.Free;
    One.Free;
  end;
end;

procedure TRecordSetTests.Bad_Names_Are_Refused;
begin
  Assert.WillRaise(
    procedure
    begin
      Add('www&type=NS', drtA, '1.1.1.1');
    end, EDNSException);
  Assert.AreEqual(0, FDns.Sets.Count);
end;

{ TRoute53SetTests }

function TRoute53SetTests.MakeClient: TBaseDNSProvider;
begin
  Result := TRoute53.Create('key', 'secret');
  TRoute53(Result).GoTo_(FDns.Url);
end;

procedure TRoute53SetTests.All_Pages_Are_Read;
var
  List: TObjectList<TDNSRecord>;
  I: Integer;
begin
  for I := 1 to 7 do
    Given(Format('h%d.example.com', [I]), 'A', ['1.1.1.1', '2.2.2.2']);
  Given('*.example.com', 'A', ['3.3.3.3']);
  FDns.PageSize := 2;
  List := FClient.ListRecords('example.com');
  try
    Assert.AreEqual(15, Integer(List.Count));
  finally
    List.Free;
  end;
end;

procedure TRoute53SetTests.Wildcard_Is_Found;
begin
  Given('*.example.com', 'A', ['3.3.3.3']);
  Add('*', drtA, '4.4.4.4');
  Expect('*.example.com', 'A', ['3.3.3.3', '4.4.4.4']);
end;

procedure TRoute53SetTests.Apex_NS_Is_Not_Deleted_To_Be_Changed;
begin
  Given('example.com', 'NS', ['ns1.example.net.']);
  Add('@', drtNS, 'ns2.example.net');
  Expect('example.com', 'NS', ['ns1.example.net.', 'ns2.example.net.']);
  Assert.DoesNotContain(FDns.LastBody, 'DELETE');
end;

{ TGoogleSetTests }

function TGoogleSetTests.MakeClient: TBaseDNSProvider;
begin
  Result := TGoogle.Create('project', 'token');
  TGoogle(Result).GoTo_(FDns.Url);
end;

procedure TGoogleSetTests.All_Pages_Are_Read;
var
  List: TObjectList<TDNSRecord>;
  I: Integer;
begin
  for I := 1 to 7 do
    Given(Format('h%d.example.com', [I]), 'A', ['1.1.1.1', '2.2.2.2']);
  FDns.PageSize := 2;
  List := FClient.ListRecords('example.com');
  try
    Assert.AreEqual(14, Integer(List.Count));
  finally
    List.Free;
  end;
end;

{ TAzureSetTests }

function TAzureSetTests.MakeClient: TBaseDNSProvider;
begin
  Result := TAzure.Create('tenant', 'client', 'secret', 'sub', 'group');
  TAzure(Result).GoTo_(FDns.Url);
end;

function TAzureSetTests.Raw(const AType, AText: string): string;
begin
  if AType = 'TXT' then
    Result := '{"value":["' + AText + '"]}'
  else if AType = 'A' then
    Result := '{"ipv4Address":"' + AText + '"}'
  else
    Result := '{}';
end;

procedure TAzureSetTests.Old_Id_Of_The_Api_Works;
begin
  Given('www.example.com', 'A', ['1.1.1.1']);
  FClient.DeleteRecord('example.com', '/subscriptions/s/resourceGroups/g/providers/Microsoft.Network/dnszones/example.com/A/www');
  Assert.AreEqual(0, FDns.Sets.Count);
end;

{ TPathTests }

procedure TPathTests.Empty_Or_Foreign_Ids_Send_Nothing;
var
  Client: TBaseDNSProvider;
  Id: string;
begin
  for Client in TArray<TBaseDNSProvider>.Create(TVultrDNSProvider.Create('x'), TDigitalOceanDNSProvider.Create('x'),
    TCloudflareDNSProvider.Create('x'), TBunnyDNSProvider.Create('x')) do
    try
      for Id in ['', ' ', '..', '../../other', '1?x=1'] do
        try
          Client.DeleteRecord('example.com', Id);
          Assert.Fail('It was sent');
        except
          on E: EDNSException do
            Assert.Contains(E.Message, 'record id');
        end;
    finally
      Client.Free;
    end;
end;

procedure TPathTests.Bunny_Reads_The_Kinds;
var
  Dns: TFakeDns;
  Client: TBunny;
  List: TObjectList<TDNSRecord>;
begin
  List := nil;
  Client := nil;
  Dns := TFakeDns.Create;
  try
    Client := TBunny.Create('x');
    Client.GoTo_(Dns.Url);
    List := Client.ListRecords('example.com');
    Assert.AreEqual(2, Integer(List.Count), 'A redirect is not a record');
    Assert.AreEqual(Ord(drtMX), Ord(List[0].RecordType));
    Assert.AreEqual(Ord(drtCAA), Ord(List[1].RecordType));
    Assert.AreEqual('issue', List[1].Tag);
  finally
    List.Free;
    Client.Free;
    Dns.Free;
  end;
end;

procedure TPathTests.Ubiquiti_Wants_Https;
begin
  Assert.WillRaise(
    procedure
    begin
      TUbiquitiDNSProvider.Create('http://unifi.example.com', 'u', 'p', '').Free;
    end, EDNSException);
end;

initialization
  TDUnitX.RegisterTestFixture(TRoute53SetTests);
  TDUnitX.RegisterTestFixture(TGoogleSetTests);
  TDUnitX.RegisterTestFixture(TAzureSetTests);
  TDUnitX.RegisterTestFixture(TPathTests);

end.
