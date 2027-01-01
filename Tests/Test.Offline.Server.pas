unit Test.Offline.Server;

// Stand-ins for the APIs of Route 53, Google Cloud DNS and Azure DNS on this machine. They keep
// record sets as the real ones do, and refuse what those refuse: a deletion that does not match
// what is there, a creation of what exists, and a change of an older version.

interface

uses
  System.SysUtils, System.Classes, System.JSON, System.Generics.Collections, System.SyncObjs,
  IdContext, IdCustomHTTPServer, IdHTTPServer;

type
  TFakeSet = class
    Name, TypeName: string;
    TTL, Version: Integer;
    Values: TArray<string>;
    Special: Boolean;            // an alias
    function Key: string;
  end;

  TFakeDns = class
  strict private
    FServer: TIdHTTPServer;
    FLock: TCriticalSection;
    procedure AnyLogin(AContext: TIdContext; const AType, AData: string; var AUser, APassword: string; var AHandled: Boolean);
    procedure Answer(AContext: TIdContext; ARequest: TIdHTTPRequestInfo; AResponse: TIdHTTPResponseInfo);
    function Route53(const AMethod, AQuery, ABody: string; out ACode: Integer): string;
    function Google(const AMethod, APath, ABody: string; AParams: TStrings; out ACode: Integer): string;
    function Azure(const AMethod, APath, ABody: string; AHeaders: TStrings; out ACode: Integer): string;
  public
    Sets: TObjectList<TFakeSet>;
    Calls: TStringList;          // method and address of each request
    LastBody: string;
    PageSize: Integer;
    constructor Create;
    destructor Destroy; override;
    function Url: string;
    procedure Put(const AName, AType: string; const AValues: TArray<string>; ATTL: Integer = 300; ASpecial: Boolean = False);
    function Find(const AName, AType: string): TFakeSet;
    // The values in order, or '-' when there is no such set
    function Show(const AName, AType: string): string;
  end;

implementation

uses
  System.StrUtils, System.NetEncoding, System.Generics.Defaults, Xml.XMLIntf, Xml.XMLDoc, Xml.xmldom, Xml.adomxmldom;

function TFakeSet.Key: string;
begin
  Result := Name + ' ' + TypeName;
end;

constructor TFakeDns.Create;
begin
  Sets := TObjectList<TFakeSet>.Create(True);
  Calls := TStringList.Create;
  FLock := TCriticalSection.Create;
  PageSize := 100;
  FServer := TIdHTTPServer.Create(nil);
  FServer.ParseParams := True;
  FServer.OnCommandGet := Answer;
  FServer.OnParseAuthentication := AnyLogin;
  FServer.OnCommandOther := Answer;
  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    Port := 0;
  end;
  FServer.Active := True;
end;

destructor TFakeDns.Destroy;
begin
  FServer.Active := False;
  FServer.Free;
  FLock.Free;
  Calls.Free;
  Sets.Free;
  inherited;
end;

procedure TFakeDns.AnyLogin(AContext: TIdContext; const AType, AData: string; var AUser, APassword: string; var AHandled: Boolean);
begin
  AHandled := True;
end;

function TFakeDns.Url: string;
begin
  Result := 'http://127.0.0.1:' + IntToStr(FServer.Bindings[0].Port);
end;

procedure TFakeDns.Put(const AName, AType: string; const AValues: TArray<string>; ATTL: Integer; ASpecial: Boolean);
var
  One: TFakeSet;
begin
  One := Find(AName, AType);
  if (One = nil) or ASpecial then
  begin
    One := TFakeSet.Create;
    Sets.Add(One);
  end;
  One.Name := AName;
  One.TypeName := AType;
  One.Values := AValues;
  One.TTL := ATTL;
  One.Special := ASpecial;
  Inc(One.Version);
end;

function TFakeDns.Find(const AName, AType: string): TFakeSet;
begin
  for Result in Sets do
    if SameText(Result.Name, AName) and SameText(Result.TypeName, AType) then
      Exit;
  Result := nil;
end;

function TFakeDns.Show(const AName, AType: string): string;
var
  One: TFakeSet;
  Values: TArray<string>;
begin
  One := Find(AName, AType);
  if One = nil then
    Exit('-');
  Values := Copy(One.Values);
  TArray.Sort<string>(Values);
  Result := string.Join(' | ', Values);
end;

procedure TFakeDns.Answer(AContext: TIdContext; ARequest: TIdHTTPRequestInfo; AResponse: TIdHTTPResponseInfo);
var
  Body, Text: string;
  Code: Integer;
  Bytes: TBytes;
begin
  FLock.Enter;
  try
    Calls.Add(ARequest.Command + ' ' + ARequest.URI + IfThen(ARequest.QueryParams <> '', '?' + ARequest.QueryParams));
    Body := '';
    if ARequest.PostStream <> nil then
    begin
      SetLength(Bytes, ARequest.PostStream.Size);
      ARequest.PostStream.Position := 0;
      ARequest.PostStream.ReadBuffer(Bytes, Length(Bytes));
      Body := TEncoding.UTF8.GetString(Bytes);
    end
    else
      Body := ARequest.UnparsedParams;
    LastBody := Body;
    Code := 200;
    AResponse.ContentType := 'application/json';
    try
      if ARequest.URI.StartsWith('/2013') then
      begin
        AResponse.ContentType := 'application/xml';
        Text := Route53(ARequest.Command, ARequest.QueryParams, Body, Code);
      end
      else if ARequest.URI.StartsWith('/dnszone') then
        Text := '{"Items":[{"Id":1,"Domain":"example.com","Records":[{"Id":1,"Type":4,"Value":"m","Priority":5},' +
          '{"Id":2,"Type":9,"Flags":0,"Tag":"issue","Value":"ca"},{"Id":3,"Type":5,"Value":"redirect"}]}]}'
      else if ARequest.URI.StartsWith('/projects') then
        Text := Google(ARequest.Command, ARequest.URI, Body, ARequest.Params, Code)
      else
        Text := Azure(ARequest.Command, ARequest.URI, Body, ARequest.RawHeaders, Code);
    except
      on E: Exception do
      begin
        Code := 400;
        Text := '"' + E.Message + '"';
      end;
    end;
    AResponse.ResponseNo := Code;
    AResponse.ContentText := Text;
  finally
    FLock.Leave;
  end;
end;

function Escaped(const AText: string): string;
begin
  Result := AText.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;');
end;

function TFakeDns.Route53(const AMethod, AQuery, ABody: string; out ACode: Integer): string;
var
  Doc: IXMLDocument;
  Changes, Change, SetNode, Values: IXMLNode;
  I, J, Shown: Integer;
  Action, Name, Kind, Part, StartName, StartType: string;
  Given: TArray<string>;
  One: TFakeSet;
  Begun: Boolean;
  Xml: TXMLDocument;
begin
  ACode := 200;
  if AMethod = 'POST' then
  begin
    Xml := TXMLDocument.Create(nil);
    Xml.DOMVendor := GetDOMVendor('ADOM XML v4');
    Doc := Xml;
    Xml.LoadFromXML(ABody);
    Changes := Doc.DocumentElement.ChildNodes[0].ChildNodes[0];
    for I := 0 to Changes.ChildNodes.Count - 1 do
    begin
      Change := Changes.ChildNodes[I];
      Action := Change.ChildNodes[0].Text;
      SetNode := Change.ChildNodes[1];
      Name := SetNode.ChildNodes[0].Text.TrimRight(['.']);
      Kind := SetNode.ChildNodes[1].Text;
      Values := SetNode.ChildNodes[3];
      Given := nil;
      for J := 0 to Values.ChildNodes.Count - 1 do
        Given := Given + [Values.ChildNodes[J].ChildNodes[0].Text];
      One := Find(Name, Kind);
      if Action = 'DELETE' then
      begin
        if (One = nil) or (string.Join('|', One.Values) <> string.Join('|', Given)) or (One.TTL <> StrToInt(SetNode.ChildNodes[2].Text)) then
          raise Exception.Create('InvalidChangeBatch: the values do not match');
        Sets.Remove(One);
      end
      else
      begin
        if (Action = 'CREATE') and (One <> nil) then
          raise Exception.Create('InvalidChangeBatch: it exists');
        Put(Name, Kind, Given, StrToInt(SetNode.ChildNodes[2].Text));
      end;
    end;
    Exit('<ChangeResourceRecordSetsResponse><ChangeInfo/></ChangeResourceRecordSetsResponse>');
  end;

  if not Calls[Calls.Count - 1].Contains('/rrset') then
    Exit('<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name></HostedZone>' +
      '</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>');

  StartName := '';
  StartType := '';
  for Part in TNetEncoding.URL.Decode(AQuery).Split(['&']) do
    if Part.StartsWith('name=') then
      StartName := Part.Substring(5).TrimRight(['.'])
    else if Part.StartsWith('type=') then
      StartType := Part.Substring(5);

  Sets.Sort(TComparer<TFakeSet>.Construct(
    function(const A, B: TFakeSet): Integer
    begin
      Result := CompareStr(A.Key, B.Key);
    end));
  Result := '<ListResourceRecordSetsResponse><ResourceRecordSets>';
  Shown := 0;
  Begun := StartName = '';
  for One in Sets do
  begin
    Begun := Begun or (CompareStr(One.Key, (StartName + ' ' + StartType).TrimRight) >= 0);
    if not Begun then
      Continue;
    if Shown = PageSize then
      Exit(Result + '</ResourceRecordSets><IsTruncated>true</IsTruncated><NextRecordName>' + One.Name.Replace('*', '\052') +
        '.</NextRecordName><NextRecordType>' + One.TypeName + '</NextRecordType></ListResourceRecordSetsResponse>');
    Inc(Shown);
    Result := Result + '<ResourceRecordSet><Name>' + One.Name.Replace('*', '\052') + '.</Name><Type>' + One.TypeName + '</Type>';
    if One.Special then
      Result := Result + '<AliasTarget><DNSName>x.</DNSName></AliasTarget>'
    else
    begin
      Result := Result + '<TTL>' + IntToStr(One.TTL) + '</TTL><ResourceRecords>';
      for Part in One.Values do
        Result := Result + '<ResourceRecord><Value>' + Escaped(Part) + '</Value></ResourceRecord>';
      Result := Result + '</ResourceRecords>';
    end;
    Result := Result + '</ResourceRecordSet>';
  end;
  Result := Result + '</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>';
end;

function TFakeDns.Google(const AMethod, APath, ABody: string; AParams: TStrings; out ACode: Integer): string;
var
  Body, Item: TJSONValue;
  List, Values: TJSONArray;
  Answer: TJSONObject;
  Value: TJSONValue;
  One: TFakeSet;
  Given: TArray<string>;
  Name, Part: string;
  First, I: Integer;
begin
  ACode := 200;
  if APath.EndsWith('/managedZones') then
    Exit('{"managedZones":[{"name":"zone1","dnsName":"example.com."}]}');

  if AMethod = 'POST' then
  begin
    Body := TJSONObject.ParseJSONValue(ABody);
    try
      if Body = nil then
        raise Exception.Create('The body is missing');
      if Body.TryGetValue<TJSONArray>('deletions', List) then
        for Item in List do
        begin
          Given := nil;
          for Value in Item.GetValue<TJSONArray>('rrdatas') do
            Given := Given + [Value.Value];
          One := Find(Item.GetValue<string>('name').TrimRight(['.']), Item.GetValue<string>('type'));
          if (One = nil) or (string.Join('|', One.Values) <> string.Join('|', Given)) or (One.TTL <> Item.GetValue<Integer>('ttl')) then
            raise Exception.Create('preconditionFailed');
          Sets.Remove(One);
        end;
      if Body.TryGetValue<TJSONArray>('additions', List) then
        for Item in List do
        begin
          Name := Item.GetValue<string>('name').TrimRight(['.']);
          if Find(Name, Item.GetValue<string>('type')) <> nil then
            raise Exception.Create('alreadyExists');
          Given := nil;
          for Value in Item.GetValue<TJSONArray>('rrdatas') do
            Given := Given + [Value.Value];
          Put(Name, Item.GetValue<string>('type'), Given, Item.GetValue<Integer>('ttl'));
        end;
    finally
      Body.Free;
    end;
    Exit('{"status":"pending"}');
  end;

  if (AParams.Values['type'] <> '') and (AParams.Values['name'] = '') then
    raise Exception.Create('type without name');
  Answer := TJSONObject.Create;
  try
    List := TJSONArray.Create;
    Answer.AddPair('rrsets', List);
    First := StrToIntDef(AParams.Values['pageToken'], 0);
    for I := First to Sets.Count - 1 do
    begin
      if I = First + PageSize then
      begin
        Answer.AddPair('nextPageToken', IntToStr(I));
        Break;
      end;
      One := Sets[I];
      if (AParams.Values['name'] <> '') and not SameText(AParams.Values['name'], One.Name + '.') or
        (AParams.Values['type'] <> '') and not SameText(AParams.Values['type'], One.TypeName) then
        Continue;
      Item := TJSONObject.Create;
      List.AddElement(Item);
      TJSONObject(Item).AddPair('name', One.Name + '.');
      TJSONObject(Item).AddPair('type', One.TypeName);
      TJSONObject(Item).AddPair('ttl', TJSONNumber.Create(One.TTL));
      if One.Special then
        TJSONObject(Item).AddPair('routingPolicy', TJSONObject.Create);
      Values := TJSONArray.Create;
      TJSONObject(Item).AddPair('rrdatas', Values);
      for Part in One.Values do
        Values.Add(Part);
    end;
    Result := Answer.ToJSON;
  finally
    Answer.Free;
  end;
end;

// Here a value is the JSON of one entry
function TFakeDns.Azure(const AMethod, APath, ABody: string; AHeaders: TStrings; out ACode: Integer): string;
var
  Parts: TArray<string>;
  Name, Kind, Field: string;
  One: TFakeSet;
  Body, Value: TJSONValue;
  Props: TJSONObject;
  List: TJSONArray;
  Given: TArray<string>;

  function AsJson(ASet: TFakeSet): string;
  var
    Relative: string;
  begin
    Relative := '@';
    if ASet.Name <> 'example.com' then
      Relative := ASet.Name.Substring(0, Length(ASet.Name) - Length('.example.com'));
    Result := Format('{"name":"%s","etag":"v%d","type":"Microsoft.Network/dnszones/%s","properties":{"TTL":%d,"metadata":{"owner":"me"},',
      [Relative, ASet.Version, ASet.TypeName, ASet.TTL]);
    if ASet.Special then
      Result := Result + '"targetResource":{"id":"/x"}}}'
    else if ASet.TypeName = 'CNAME' then
      Result := Result + '"CNAMERecord":' + ASet.Values[0] + '}}'
    else
      Result := Result + '"' + ASet.TypeName + 'Records":[' + string.Join(',', ASet.Values) + ']}}';
  end;

begin
  ACode := 200;
  Parts := APath.Substring(APath.IndexOf('/dnsZones/') + 10).Split(['/']);
  if Length(Parts) = 1 then
    Exit('{"name":"example.com","properties":{}}');
  Kind := Parts[1];
  if Length(Parts) = 2 then
  begin
    Result := '';
    for One in Sets do
      if (Kind = 'recordsets') or SameText(Kind, One.TypeName) then
        Result := Result + IfThen(Result <> '', ',') + AsJson(One);
    Exit('{"value":[' + Result + ']}');
  end;

  Name := IfThen(Parts[2] = '@', 'example.com', Parts[2] + '.example.com');
  One := Find(Name, Kind);
  if AMethod = 'GET' then
  begin
    if One = nil then
    begin
      ACode := 404;
      Exit('{"code":"NotFound"}');
    end;
    Exit(AsJson(One));
  end;

  Field := AHeaders.Values['If-Match'].Trim;
  if (One <> nil) and (AHeaders.Values['If-None-Match'].Trim = '*') or
    (Field <> '') and ((One = nil) or (Field <> 'v' + IntToStr(One.Version))) then
  begin
    ACode := 412;
    Exit('{"code":"PreconditionFailed"}');
  end;
  if AMethod = 'DELETE' then
  begin
    Sets.Remove(One);
    Exit('');
  end;

  Body := TJSONObject.ParseJSONValue(ABody);
  try
    Props := Body.GetValue<TJSONObject>('properties');
    Given := nil;
    if Kind = 'CNAME' then
      Given := [Props.GetValue<TJSONObject>('CNAMERecord').ToJSON]
    else
    begin
      List := Props.GetValue<TJSONArray>(Kind + 'Records');
      for Value in List do
        Given := Given + [Value.ToJSON];
    end;
    if (One <> nil) and (Props.GetValue<string>('metadata.owner') <> 'me') then
      raise Exception.Create('The metadata is lost');
    Put(Name, Kind, Given, Props.GetValue<Integer>('TTL'));
  finally
    Body.Free;
  end;
  Result := AsJson(Find(Name, Kind));
end;

end.
