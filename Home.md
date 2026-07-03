# Networking VPC Flow Logs + análisis de tráfico — Auditoría y detección de anomalías de red

## Objetivo

Activar **VPC Flow Logs** enviándolos a CloudWatch Logs, analizar el tráfico real de una VPC con **Logs Insights**, y detectar patrones que indicarían tráfico rechazado sistemáticamente — el mecanismo estándar de auditoría y forense de red en AWS cuando hace falta responder a "¿quién intentó conectar a qué, y se le permitió o no?".

## Qué son exactamente los VPC Flow Logs

Flow Logs capturan **metadatos de las conexiones IP** que entran y salen de las interfaces de red de una VPC — **no el contenido del tráfico** (no es un `tcpdump`, no se ven payloads ni se pueden inspeccionar paquetes), sino el equivalente a un registro de llamadas telefónicas: quién llamó a quién, cuándo, por cuánto tiempo, y si la llamada se aceptó o rechazó. Cada registro incluye IP origen/destino, puertos, protocolo, número de paquetes/bytes, y **el veredicto: `ACCEPT` o `REJECT`** — este último campo es el que hace que Flow Logs sea tan valioso para depurar problemas de Security Groups/NACLs y para detectar actividad sospechosa.

## Los tres niveles donde se pueden activar Flow Logs

| Nivel | Alcance | Caso de uso típico |
|---|---|---|
| VPC | Toda la VPC, todas las ENIs | Auditoría general, cumplimiento normativo |
| Subred | Solo las ENIs de esa subred | Monitorización de un segmento específico (ej. solo la subred de bases de datos) |
| ENI individual | Una sola interfaz de red | Diagnóstico puntual de una instancia concreta |

En esta práctica se activa a nivel de VPC, el alcance más común en producción para tener visibilidad completa desde el primer día.

## Arquitectura de la práctica

```
VPC
 ├── Instancia Web (con Security Group restrictivo)
 ├── Instancia Cliente (genera tráfico permitido y denegado)
 │
 └── VPC Flow Log ──► CloudWatch Logs ──► Logs Insights (consultas)
```

## Paso 1: Plantilla CloudFormation

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Practica 9 - VPC: Flow Logs hacia CloudWatch Logs y analisis con Logs Insights.

Resources:

  Practica9Vpc:
    Type: 'AWS::EC2::VPC'
    Properties:
      CidrBlock: '10.90.0.0/16'
      EnableDnsSupport: true
      EnableDnsHostnames: true
      Tags:
        - Key: Name
          Value: 'Practica9-VPC'

  PublicSubnet:
    Type: 'AWS::EC2::Subnet'
    Properties:
      VpcId: !Ref Practica9Vpc
      CidrBlock: '10.90.1.0/24'
      AvailabilityZone: !Select [0, !GetAZs '']
      MapPublicIpOnLaunch: true
      Tags:
        - Key: Name
          Value: 'Practica9-Subnet'

  InternetGateway:
    Type: 'AWS::EC2::InternetGateway'

  AttachGateway:
    Type: 'AWS::EC2::VPCGatewayAttachment'
    Properties:
      VpcId: !Ref Practica9Vpc
      InternetGatewayId: !Ref InternetGateway

  PublicRouteTable:
    Type: 'AWS::EC2::RouteTable'
    Properties:
      VpcId: !Ref Practica9Vpc

  PublicRoute:
    Type: 'AWS::EC2::Route'
    DependsOn: AttachGateway
    Properties:
      RouteTableId: !Ref PublicRouteTable
      DestinationCidrBlock: '0.0.0.0/0'
      GatewayId: !Ref InternetGateway

  PublicSubnetRouteAssoc:
    Type: 'AWS::EC2::SubnetRouteTableAssociation'
    Properties:
      SubnetId: !Ref PublicSubnet
      RouteTableId: !Ref PublicRouteTable

  ## ============================================
  ## VPC FLOW LOGS
  ## ============================================
  FlowLogsLogGroup:
    Type: 'AWS::Logs::LogGroup'
    Properties:
      LogGroupName: '/practica9/vpc-flow-logs'
      RetentionInDays: 7

  FlowLogsRole:
    Type: 'AWS::IAM::Role'
    Properties:
      RoleName: 'Practica9-FlowLogs-Role'
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'vpc-flow-logs.amazonaws.com'
            Action: 'sts:AssumeRole'
      Policies:
        - PolicyName: 'FlowLogsToCloudWatch'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - 'logs:CreateLogGroup'
                  - 'logs:CreateLogStream'
                  - 'logs:PutLogEvents'
                  - 'logs:DescribeLogGroups'
                  - 'logs:DescribeLogStreams'
                Resource: !GetAtt FlowLogsLogGroup.Arn

  VpcFlowLog:
    Type: 'AWS::EC2::FlowLog'
    Properties:
      ResourceType: 'VPC'
      ResourceId: !Ref Practica9Vpc
      TrafficType: 'ALL'
      LogDestinationType: 'cloud-watch-logs'
      LogGroupName: !Ref FlowLogsLogGroup
      DeliverLogsPermissionArn: !GetAtt FlowLogsRole.Arn
      LogFormat: '${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${packets} ${bytes} ${start} ${end} ${action} ${log-status}'
      Tags:
        - Key: Name
          Value: 'Practica9-FlowLog'

  ## ============================================
  ## Instancia Web con SG restrictivo (para generar trafico REJECT)
  ## ============================================
  WebSecurityGroup:
    Type: 'AWS::EC2::SecurityGroup'
    Properties:
      GroupDescription: 'Permite SOLO HTTP (80), deniega implicitamente el resto'
      VpcId: !Ref Practica9Vpc
      SecurityGroupIngress:
        - IpProtocol: 'tcp'
          FromPort: 80
          ToPort: 80
          CidrIp: '0.0.0.0/0'

  InstanceRole:
    Type: 'AWS::IAM::Role'
    Properties:
      RoleName: 'Practica9-Instance-Role'
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'ec2.amazonaws.com'
            Action: 'sts:AssumeRole'
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore'

  InstanceProfile:
    Type: 'AWS::IAM::InstanceProfile'
    Properties:
      Roles:
        - !Ref InstanceRole

  WebInstance:
    Type: 'AWS::EC2::Instance'
    Properties:
      ImageId: '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}'
      InstanceType: 't3.micro'
      IamInstanceProfile: !Ref InstanceProfile
      SubnetId: !Ref PublicSubnet
      SecurityGroupIds:
        - !GetAtt WebSecurityGroup.GroupId
      Tags:
        - Key: Name
          Value: 'Practica9-Web'
      UserData:
        Fn::Base64: |
          #!/bin/bash
          dnf install -y nginx
          echo "<h1>Practica 9 - Flow Logs</h1>" > /usr/share/nginx/html/index.html
          systemctl enable nginx
          systemctl start nginx

Outputs:
  WebInstanceId:
    Value: !Ref WebInstance
  WebInstancePublicIp:
    Value: !GetAtt WebInstance.PublicIp
  WebInstancePrivateIp:
    Value: !GetAtt WebInstance.PrivateIp
  LogGroupName:
    Value: !Ref FlowLogsLogGroup
```

**Puntos clave de la plantilla:**

- **`TrafficType: 'ALL'`** — captura tanto tráfico `ACCEPT` como `REJECT`. Las otras opciones son `ACCEPT` o `REJECT` por separado; en fase de auditoría/aprendizaje, `ALL` es lo recomendable, aunque en producción con mucho volumen a veces se filtra solo a `REJECT` para reducir coste de almacenamiento si el único objetivo es detectar intentos bloqueados.
- **`LogFormat` personalizado** — en vez del formato por defecto (que incluye muchos campos), se definen explícitamente los campos deseados, en un orden legible para las consultas de Logs Insights posteriores. `action` (ACCEPT/REJECT) y `log-status` son los campos clave para esta práctica.
- **`WebSecurityGroup` permite solo el puerto 80** — deliberadamente restrictivo, para que cualquier intento de conexión a otro puerto (22, 443, etc.) genere tráfico `REJECT` visible en los Flow Logs, dando algo real que analizar.
- **`FlowLogsRole`** necesita permisos específicos de CloudWatch Logs (`CreateLogStream`, `PutLogEvents`) — sin este rol, el Flow Log se crearía pero nunca conseguiría escribir ningún registro, un fallo silencioso frecuente si se olvida este paso.

## Paso 2: Desplegar

```bash
aws cloudformation deploy --template-file practica9-flow-logs.yaml --stack-name Practica9-VPC --capabilities CAPABILITY_NAMED_IAM --region eu-west-1
```

## Paso 3: Genera tráfico variado — permitido y denegado

```bash
WEB_PUBLIC_IP=$(aws cloudformation describe-stacks --stack-name Practica9-VPC --region eu-west-1 --query "Stacks[0].Outputs[?OutputKey=='WebInstancePublicIp'].OutputValue" --output text)

echo "=== Trafico permitido (puerto 80) ==="
for i in {1..5}; do
  curl -s -o /dev/null -w "%{http_code}\n" http://$WEB_PUBLIC_IP
done

echo "=== Trafico denegado (puerto 22, no esta en el SG) ==="
for i in {1..5}; do
  timeout 2 bash -c "echo > /dev/tcp/$WEB_PUBLIC_IP/22" 2>/dev/null
done

echo "=== Trafico denegado (puerto 443, tampoco esta en el SG) ==="
for i in {1..5}; do
  timeout 2 curl -s -o /dev/null --max-time 2 https://$WEB_PUBLIC_IP 2>/dev/null
done
```

## Paso 4: Espera a que los Flow Logs se entreguen

Flow Logs no son en tiempo real estricto — hay un delay típico de 5-10 minutos entre que ocurre el tráfico y que aparece en CloudWatch Logs. Es un buen momento para tener presente que Flow Logs es una herramienta de **auditoría forense**, no de monitorización en vivo (para eso están las métricas de CloudWatch de los propios servicios).

```bash
sleep 300
```

## Paso 5: Consulta con Logs Insights — el ejercicio central de la práctica

Ve a **CloudWatch → Logs → Logs Insights**, selecciona el log group `/practica9/vpc-flow-logs`.

**Query 1 — Todo el tráfico rechazado, el más útil para troubleshooting de Security Groups:**

```
fields @timestamp, srcaddr, dstaddr, dstport, protocol, action
| filter action = "REJECT"
| sort @timestamp desc
| limit 20
```

**Query 2 — Agrupa los rechazos por puerto de destino, para ver qué puertos están siendo "atacados" o mal configurados:**

```
fields dstport, action
| filter action = "REJECT"
| stats count(*) as intentos_rechazados by dstport
| sort intentos_rechazados desc
```

**Query 3 — Top IPs origen con más tráfico rechazado (relevante para detección de escaneo de puertos):**

```
fields srcaddr, action
| filter action = "REJECT"
| stats count(*) as intentos by srcaddr
| sort intentos desc
| limit 10
```

**Query 4 — Volumen de datos transferidos por el tráfico aceptado (para detectar exfiltración anómala de datos):**

```
fields srcaddr, dstaddr, bytes
| filter action = "ACCEPT"
| stats sum(bytes) as total_bytes by srcaddr, dstaddr
| sort total_bytes desc
```

## Paso 6: Correlaciona con Security Groups vs NACLs

Este es el punto donde Flow Logs demuestra su valor práctico real. Diagnosticar si un fallo de conectividad viene del Security Group o de la NACL suele requerir pruebas manuales de `curl`/`ping` y razonamiento. **Con Flow Logs, la respuesta está directamente en el log:**

```
fields @timestamp, srcaddr, dstport, action, log-status
| filter dstport = 22
| sort @timestamp desc
```

Si aparecen registros con `action: REJECT`, se confirma con certeza que **algo** bloqueó ese tráfico — aunque Flow Logs no indica explícitamente si fue el Security Group o la NACL (esa distinción no está en el campo `action`), el hecho de que **haya** un registro REJECT confirma que el tráfico llegó hasta la interfaz de red y fue evaluado, lo cual ya descarta problemas de enrutamiento como causa — acota significativamente dónde seguir buscando.

## Paso 7: (Opcional) Crea una alarma sobre volumen de tráfico rechazado

Conectando con la serie de Observabilidad, esto se puede convertir en una alarma real:

```bash
aws logs put-metric-filter \
  --log-group-name /practica9/vpc-flow-logs \
  --filter-name "TraficoRechazado" \
  --filter-pattern '[version, account, interface, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action="REJECT", status]' \
  --metric-transformations metricName=IntentosRechazados,metricNamespace=Practica9/FlowLogs,metricValue=1 \
  --region eu-west-1
```

Esto crea una métrica de CloudWatch a partir del patrón de logs, sobre la cual se puede construir exactamente el mismo tipo de alarma que en la práctica de Alarmas y Notificaciones de la serie de Observabilidad — un buen ejercicio de síntesis entre ambas series.

## Paso 8: Limpieza

```bash
aws cloudformation delete-stack --stack-name Practica9-VPC --region eu-west-1
aws cloudformation describe-stacks --stack-name Practica9-VPC --region eu-west-1
```
