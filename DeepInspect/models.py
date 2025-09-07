from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, JSON, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime

Base = declarative_base()

class Scan(Base):
    __tablename__ = 'scans'
    
    id = Column(Integer, primary_key=True)
    file_path = Column(String, nullable=False)
    file_type = Column(String)
    scan_date = Column(DateTime, default=datetime.utcnow)
    hashes = Column(JSON)
    entropy = Column(Float)
    extracted_ips = Column(JSON)
    extracted_urls = Column(JSON)
    yara_matches = Column(JSON)
    virus_total_result = Column(JSON)
    heuristic_analysis = Column(JSON)
    url_reputation = Column(JSON)
    file_metadata = Column(JSON)
    
    def to_dict(self):
        return {
            'id': self.id,
            'file_path': self.file_path,
            'file_type': self.file_type,
            'scan_date': self.scan_date.isoformat(),
            'hashes': self.hashes,
            'entropy': self.entropy,
            'extracted_ips': self.extracted_ips,
            'extracted_urls': self.extracted_urls,
            'yara_matches': self.yara_matches,
            'virus_total_result': self.virus_total_result,
            'heuristic_analysis': self.heuristic_analysis,
            'url_reputation': self.url_reputation,
            'file_metadata': self.file_metadata
        }

# Create database engine
engine = create_engine('sqlite:///deepinspect.db')
Base.metadata.create_all(engine) 