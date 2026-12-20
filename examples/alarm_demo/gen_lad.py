"""Writes alarm_lad.xml: a TIA Openness (SimaticML) export of the LAD function block "AlarmLad" plus its PLC tag table.
  N1: --[ Phase %M10.2 ]--[/ Inhibit %M10.3 ]--( Alarm1 %M10.0 )      alarm 1, raised / cleared by the LAD network
  N2: --[ Alarm1 %M10.0 ]--[ Alarm2 %M10.1 ]--( Both %M10.4 )         both alarms active
  N3: --[ Alarm2 %M10.1 ]--( S Latched %M10.5 )                      alarm 2 was seen (set coil, reset by a client)
"""
import os
TAGS = [("Alarm1", "%M10.0"), ("Alarm2", "%M10.1"), ("Phase", "%M10.2"), ("Inhibit", "%M10.3"), ("Both", "%M10.4"),
        ("Latched", "%M10.5")]
def acc(uid, tag): return '<Access Scope="GlobalVariable" UId="%s"><Symbol><Component Name="%s" /></Symbol></Access>\n' % (uid, tag)
def part(uid, name): return '<Part Name="%s" UId="%s" />\n' % (name, uid)
def wire(uid, a, b):
    def con(c):
        if c == 'rail': return '<Powerrail />'
        if c[0] == 'id': return '<IdentCon UId="%s" />' % c[1]
        return '<NameCon UId="%s" Name="%s" />' % (c[1], c[2])
    return '<Wire UId="%s">%s%s</Wire>\n' % (uid, con(a), con(b))
def net(contacts, coil):
    """contacts: [(part, tag)], coil: (part, tag) -> FlgNet of one series rung"""
    parts, wires, uid = [], [], 21
    prev = 'rail'
    for name, tag in contacts + [coil]:
        p, a = str(uid), str(uid + 1); uid += 2
        parts += [part(p, name), acc(a, tag)]
        wires.append(wire(str(100 + len(wires)), prev, ('pin', p, 'in')))
        wires.append(wire(str(100 + len(wires)), ('id', a), ('pin', p, 'operand')))
        prev = ('pin', p, 'out')
    return ('<NetworkSource><FlgNet xmlns="http://www.siemens.com/automation/Openness/SW/NetworkSource/FlgNet/v4"><Parts>\n%s'
            '</Parts><Wires>\n%s</Wires></FlgNet></NetworkSource>' % (''.join(parts), ''.join(wires)))
nets = [net([('Contact', 'Phase'), ('NegatedContact', 'Inhibit')], ('Coil', 'Alarm1')),
        net([('Contact', 'Alarm1'), ('Contact', 'Alarm2')], ('Coil', 'Both')),
        net([('Contact', 'Alarm2')], ('SCoil', 'Latched'))]
tags = ''.join('<SW.PlcTag ID="T%d"><AttributeList><Name>%s</Name><LogicalAddress>%s</LogicalAddress><DataType>Bool</DataType>'
               '</AttributeList></SW.PlcTag>\n' % (100 + i, n, a) for i, (n, a) in enumerate(TAGS))
units = ''.join('<SW.Blocks.CompileUnit ID="%d" CompositionName="CompileUnits"><AttributeList>%s<ProgrammingLanguage>LAD'
                '</ProgrammingLanguage></AttributeList></SW.Blocks.CompileUnit>\n' % (10 + i, n) for i, n in enumerate(nets))
doc = ('<?xml version="1.0" encoding="utf-8"?>\n<Document><Engineering version="V16" />\n'
       '<SW.PlcTagTable ID="9"><AttributeList><Name>Alarms</Name></AttributeList><ObjectList>\n%s</ObjectList></SW.PlcTagTable>\n'
       '<SW.Blocks.FB ID="1"><AttributeList><Name>AlarmLad</Name><Number>10</Number><ProgrammingLanguage>LAD</ProgrammingLanguage>'
       '<MemoryLayout>Standard</MemoryLayout><Interface><Sections xmlns="http://www.siemens.com/automation/Openness/SW/Interface/v4">'
       '<Section Name="Input" /><Section Name="Output" /><Section Name="Static" /></Sections></Interface></AttributeList>'
       '<ObjectList>\n%s</ObjectList></SW.Blocks.FB>\n</Document>\n' % (tags, units))
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'alarm_lad.xml'), 'w').write(doc)
print('alarm_lad.xml: FB AlarmLad (LAD), %d networks, %d tags' % (len(nets), len(TAGS)))
